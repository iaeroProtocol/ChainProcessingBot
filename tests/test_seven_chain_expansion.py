"""Audit M2 controls: 7-chain Aero coverage, Alchemy URL derivation, adaptive eth_getLogs ceiling,
and safe 3->7 chain warm-up transition without false degradation."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import main  # noqa: E402
import position_earnings as pe  # noqa: E402
import realized_yield as ry  # noqa: E402
from test_measured_headline import (  # noqa: E402
    World, SimChain, SimReader, FakePF, RUN0, DAY, EST, LS,
    WETH, USDC, AERO, ETH_WETH, ETH_USDT, RH_WETH, RH_USDG,
    PRICES, DEC, SYM, RATES, BLOCK_TIME, daily_harvests, daily_fundings,
)


class SevenChainConfigAndRpcTest(unittest.TestCase):
    def test_default_required_chains_include_all_seven_active_aero_chains(self):
        self.assertEqual(pe.DEFAULT_REQUIRED_CHAINS, (8453, 1, 4663, 42161, 10, 57073, 99901))
        for cid in (4663, 42161, 10, 57073, 99901):
            self.assertIn(cid, pe.CHAIN_PRICE_MAPS)
            self.assertIn(pe.ZERO, pe.CHAIN_PRICE_MAPS[cid])

    def test_derive_alchemy_url_and_candidate_precedence(self):
        base = "https://base-mainnet.g.alchemy.com/v2/test-key-123"
        self.assertEqual(
            main._derive_alchemy_url(base, "elysium-mainnet"),
            "https://elysium-mainnet.g.alchemy.com/v2/test-key-123",
        )
        self.assertEqual(
            main._derive_alchemy_url(base + "/", "ink-mainnet"),
            "https://ink-mainnet.g.alchemy.com/v2/test-key-123",
        )
        self.assertIsNone(main._derive_alchemy_url("https://mainnet.base.org", "opt-mainnet"))
        self.assertIsNone(main._derive_alchemy_url(None, "opt-mainnet"))

        with mock.patch.dict(os.environ, {"OP_RPC_URL": "   "}, clear=True):
            self.assertEqual(
                main._leaf_rpc_candidates(("OP_RPC_URL", "OPTIMISM_RPC_URL"), "opt-mainnet", pe.OPTIMISM_RPC, base),
                ["https://opt-mainnet.g.alchemy.com/v2/test-key-123", pe.OPTIMISM_RPC],
            )
        with mock.patch.dict(os.environ, {"OPTIMISM_RPC_URL": "https://custom.op.invalid"}, clear=True):
            self.assertEqual(
                main._leaf_rpc_candidates(("OP_RPC_URL", "OPTIMISM_RPC_URL"), "opt-mainnet", pe.OPTIMISM_RPC, base),
                ["https://custom.op.invalid"],
            )

    def test_redact_scrubs_urllib3_schemeless_alchemy_paths_and_env_tokens(self):
        import job_runtime as jr
        secret = "AlchemySecretKey9876543210abcdef"
        err = (f"HTTPSConnectionPool(host='ink-mainnet.g.alchemy.com', port=443): "
               f"Max retries exceeded with url: /v2/{secret} (Caused by NewConnectionError)")
        with mock.patch.dict(os.environ, {"BASE_RPC_URL": f"https://base-mainnet.g.alchemy.com/v2/{secret}"}):
            cleaned = jr.redact(err)
            self.assertNotIn(secret, cleaned)
            self.assertIn("[path redacted]", cleaned)
            # EVM addresses in normal logs are never scrubbed by env-secret extraction
            addr = "0x248888d396a546a69a188f3deb476964e581e9d0"
            self.assertIn(addr, jr.redact(f"token {addr} ok"))
        # Audit R2: malformed RPC URL in env must never crash RedactingFormatter / redact()
        with mock.patch.dict(os.environ, {"BAD_RPC_URL": "https://[bad"}):
            self.assertEqual(jr.redact("still logs ok"), "still logs ok")

    def test_mapped_price_fetcher_matches_defillama_keys_case_insensitively(self):
        import price_fetcher as pf_mod
        base_pf = mock.Mock()
        base_pf.fetch_batch.return_value = {}
        khype = "0x248888d396a546a69a188f3deb476964e581e9d0"
        mapped = pf_mod.MappedPriceFetcher(base_pf, pe.CHAIN_PRICE_MAPS[pe.ELYSIUM_CHAIN_ID])
        # DefiLlama returns checksummed key even though CHAIN_PRICE_MAPS stores lowercase (or vice versa)
        llama_key = "hyperliquid:0xfD739d4e423301CE9385c1fb8850539D657C296D"
        with mock.patch.object(pf_mod, "llama_prices", return_value={llama_key: 42.5}):
            got = mapped.fetch_batch([khype])
        self.assertEqual(got[khype]["priceUsd"], 42.5)

    def test_block_at_on_ink_is_unclamped_for_arbitrary_stakes_while_1584_uses_stake_floor(self):
        w3 = mock.Mock()
        w3.eth.block_number = 65_000_002
        w3.eth.get_block.side_effect = lambda b: {"timestamp": 1_700_000_000 + int(b)}
        w3.to_checksum_address.side_effect = lambda a: a
        reader = pe.ChainReader(w3, pe.INK_CHAIN_ID, block=65_000_000)
        # Arbitrary block_at(ts) before #1584's Ink allocation returns the exact pre-61M block, not 61_312_772
        self.assertEqual(reader.block_at(1_700_000_000 + 59_500_000), 59_500_000)
        # With stake floor passed explicitly (as read_chain_position does for #1584), clamps to 61_312_772
        self.assertEqual(
            reader.block_at(1_700_000_000 + 59_500_000, min_block=pe.STAKE_START_BLOCK[1584][pe.INK_CHAIN_ID]),
            61_312_772,
        )

    def test_logs_transient_503_does_not_permanently_lower_range_cap(self):
        seen_spans = []
        calls = {"n": 0}

        def fake_get_logs(flt):
            calls["n"] += 1
            span = flt["toBlock"] - flt["fromBlock"] + 1
            seen_spans.append(span)
            # Exhaust all 3 _retry attempts on chunk 1 with transient 503s so logs() halves once
            if calls["n"] <= 3:
                raise RuntimeError("503 Server Error: Service Unavailable")
            return []

        w3 = mock.Mock()
        w3.eth.block_number = 100_002
        w3.eth.get_block.return_value = {"timestamp": 1_800_000_000}
        w3.eth.get_logs.side_effect = fake_get_logs
        w3.to_checksum_address.side_effect = lambda a: a
        reader = pe.ChainReader(w3, 99901, block=100_000)
        with mock.patch("position_earnings.time.sleep"):
            res = reader.logs(None, [], from_block=1, to_block=100_000, step=10_000, min_step=500, max_step=1_000_000)
        self.assertEqual(res, [])
        # After transient 503 halved 10k -> 5k, subsequent successes must grow past 10k (cap NOT clamped to 5k!)
        self.assertGreater(max(seen_spans), 10_000)

    def test_transient_vs_log_range_classification_handles_max_retry_alchemy_429_and_deadline_exceeded(self):
        import requests
        transient_cases = [
            requests.exceptions.ConnectionError(
                "HTTPSConnectionPool(host='ink-mainnet.g.alchemy.com', port=443): "
                "Max retries exceeded with url: /v2/key (Caused by NewConnectionError)"
            ),
            RuntimeError("429 Client Error: Too Many Requests: Your app has exceeded its compute units per second capacity"),
            RuntimeError("-32005: Rate limit exceeded"),
            RuntimeError("504 Gateway Timeout: context deadline exceeded"),
            TimeoutError("timed out"),
        ]
        for err in transient_cases:
            self.assertTrue(pe._is_transient_rpc_error(err), f"expected transient: {err}")
            self.assertFalse(pe._is_log_range_error(err), f"must not be log range error: {err}")

        range_cases = [
            RuntimeError("400 Client Error: Bad Request"),
            RuntimeError("-32602: eth_getLogs is limited to a 10,000 block range"),
            RuntimeError("-32005: query returned more than 10000 results"),
            RuntimeError("500 Server Error: Log response size exceeded"),
            RuntimeError("500 Server Error: payload too large"),
            RuntimeError("-32602: range limit is 500 blocks"),
            RuntimeError("-32602: query exceeded max 500 blocks"),
            RuntimeError("-32602: range 42910000..42920000 exceeds max"),
            RuntimeError("400 Client Error: Bad Request for url: https://arb-mainnet.g.alchemy.com/v2/abc429xyz"),
            RuntimeError("413 Payload Too Large"),
        ]
        for err in range_cases:
            self.assertFalse(pe._is_transient_rpc_error(err), f"must not be transient: {err}")
            self.assertTrue(pe._is_log_range_error(err), f"expected log range error: {err}")

    def test_logs_learns_non_429_block_range_ceiling_once(self):
        """Ink caps eth_getLogs at 10,000 blocks (HTTP 400 at 20,000); ChainReader must not oscillate back into 400s."""
        seen_spans = []

        def fake_get_logs(flt):
            span = flt["toBlock"] - flt["fromBlock"] + 1
            seen_spans.append(span)
            if span > 10_000:
                raise RuntimeError("400 Client Error: Bad Request")
            return []

        w3 = mock.Mock()
        w3.eth.block_number = 50_002
        w3.eth.get_block.return_value = {"timestamp": 1_800_000_000}
        w3.eth.get_logs.side_effect = fake_get_logs
        w3.to_checksum_address.side_effect = lambda a: a
        reader = pe.ChainReader(w3, 57073, block=50_000)
        res = reader.logs(None, [], from_block=1, to_block=50_000, step=10_000, min_step=500, max_step=1_000_000)
        self.assertEqual(res, [])
        # First chunk succeeds at 10k, second probes 20k and hits 400 once, then remaining chunks stay at 10k.
        self.assertEqual(seen_spans.count(20_000), 1)
        self.assertEqual(seen_spans, [10_000, 20_000, 10_000, 10_000, 10_000, 10_000])

    def test_default_log_readers_never_exceed_10000_inclusive_blocks(self):
        """Default ChainReader.logs and ChainScanner._get_logs_chunked cap every chunk at <= 10,000 inclusive blocks."""
        from chain_scanner import ChainScanner

        seen_reader = []
        w3 = mock.Mock()
        w3.eth.block_number = 35_002
        w3.eth.get_block.return_value = {"timestamp": 1_800_000_000}
        w3.eth.get_logs.side_effect = lambda flt: (seen_reader.append(flt["toBlock"] - flt["fromBlock"] + 1), [])[1]
        w3.to_checksum_address.side_effect = lambda a: a
        reader = pe.ChainReader(w3, 8453, block=35_000)
        self.assertEqual(reader.logs(None, [], from_block=1, to_block=35_000), [])
        self.assertEqual(seen_reader, [10_000, 10_000, 10_000, 5_000])

        seen_scanner = []
        scanner = object.__new__(ChainScanner)
        scanner.w3 = mock.Mock()
        scanner.w3.to_checksum_address.side_effect = lambda a: a
        scanner.w3.eth.get_logs.side_effect = lambda flt: (seen_scanner.append(flt["toBlock"] - flt["fromBlock"] + 1), [])[1]
        self.assertEqual(list(scanner._get_logs_chunked("0x" + "11" * 20, [], 1, 25_000)), [])
        self.assertEqual(seen_scanner, [10_000, 10_000, 5_000])


class ChainExpansionWarmupTest(unittest.TestCase):
    def _seven_chain_world(self):
        """Start with a 3-chain world that has built a complete 9-day history, then expand to 7 chains."""
        w = World(harvests=daily_harvests(last_day=30), fundings=daily_fundings(last_day=30))
        for d in range(9):
            doc = w.run(RUN0 + d * DAY)
        self.assertEqual(doc["apySource"], "measured-7d")
        self.assertEqual(w.updater.measurement_status, "fresh")
        return w, doc

    def test_strict_chain_expansion_warms_up_then_turns_fresh_without_degrading(self):
        w, before = self._seven_chain_world()

        # Add simulated Arbitrum (42161), Optimism (10), Ink (57073), Elysium (99901) chains.
        extra_cids = (42161, 10, 57073, 99901)
        extra_rates = {
            42161: (ETH_WETH, 57_870_370_370, USDC, 58, USDC, 29),
            10: (ETH_WETH, 57_870_370_370, USDC, 58, USDC, 29),
            57073: (ETH_WETH, 28_935_185_185, USDC, 29, USDC, 14),
            99901: (ETH_WETH, 28_935_185_185, USDC, 29, USDC, 14),
        }
        extra_bt = {42161: 0.25, 10: 2.0, 57073: 1.0, 99901: 0.1}
        extra_prices = {cid: {ETH_WETH: 4000.0, USDC: 1.0} for cid in extra_cids}
        slug_map = {
            "ethereum": 1, "robinhood": 4663, "arbitrum": 42161,
            "optimism": 10, "ink": 57073, "elysium": 99901,
        }
        with mock.patch.dict(RATES, extra_rates), mock.patch.dict(BLOCK_TIME, extra_bt), \
             mock.patch.dict(PRICES, extra_prices):
            for cid in extra_cids:
                w.sims[cid] = SimChain(cid)
                w.chain_prices[cid] = FakePF(extra_prices[cid])

            def run_seven(now, env=None):
                e = {"EPOCH_STAKING_DISTRIBUTOR": "0x781A80fA817b5a146C440F03EF8643f4aca6588A"}
                e.update(env or {})
                from test_measured_headline import FakeDistributorWeb3, AnyEpoch, STAKED_RAW
                w3 = FakeDistributorWeb3(rewards={}, snapshot=AnyEpoch(STAKED_RAW), supply_at_start={},
                                         total_staked=STAKED_RAW)
                scanner = mock.Mock(w3=w3)
                scanner.block_hash.side_effect = lambda block: "0x" + format(int(block), "064x")
                scanner.decimals_map.side_effect = lambda toks, **k: {USDC: 6}

                class FakeWeb3:
                    @staticmethod
                    def HTTPProvider(url, request_kwargs=None):
                        return url

                    def __init__(self, url):
                        self.eth = mock.Mock(block_number=10 ** 9)

                seed = {1584: {cid: [s.gauge] for cid, s in w.sims.items()}}
                with mock.patch.dict(os.environ, e), mock.patch("time.time", return_value=now), \
                     mock.patch.object(pe, "FIRST_ALLOCATION_GAUGES", seed), \
                     mock.patch.object(pe, "LEAF_SEED_GAUGES", {}), \
                     mock.patch.object(pe, "ChainReader", side_effect=lambda w3_, cid, block=None, **k: SimReader(w.sims[cid], now)), \
                     mock.patch("web3.Web3", FakeWeb3), \
                     mock.patch.object(main, "PriceFetcher", side_effect=lambda chain_slug="base", **k: w.chain_prices[slug_map[chain_slug]]):
                    for k in ("REQUIRED_EARNINGS_CHAIN_IDS", "BASE_RPC_URL", "ETH_RPC_URL", "ROBINHOOD_RPC_URL",
                              "ARB_RPC_URL", "ARBITRUM_RPC_URL", "OP_RPC_URL", "OPTIMISM_RPC_URL",
                              "INK_RPC_URL", "ELYSIUM_RPC_URL"):
                        if k not in (env or {}):
                            os.environ.pop(k, None)
                    main._update_realized_yield(w.repo, w.updater, scanner, w.base_pf)
                return json.loads(w.repo.files[EST])

            # Days 9..14: 7d snapshot has 3 chains, current read has 7 chains -> warming_up (NOT degraded!),
            # previous headline preserved, 7-chain snapshots recorded in live_state.json.
            for d in range(9, 15):
                doc = run_seven(RUN0 + d * DAY)
                self.assertEqual(w.updater.measurement_status, "warming_up", f"day {d}")
                self.assertTrue(doc["live"]["readComplete"])
                self.assertEqual(sorted(c["chainId"] for c in doc["live"]["chains"]), sorted(pe.DEFAULT_REQUIRED_CHAINS))
                self.assertTrue(doc["live"]["trailing"]["7d"]["partial"])
                self.assertTrue(doc["live"]["trailing"]["7d"]["chainExpansion"])
                self.assertIn("chain set expanded", doc["staleReason"])
                self.assertEqual(doc["apySource"], "kept")
                self.assertAlmostEqual(doc["apyPct"], before["apyPct"], places=9)

            # Day 14 crash simulations (M2-H2): _build_live_block fails OR stake_payload fails while prev_live/live has
            # chainExpansion=True -> MUST report degraded, never warming_up!
            with mock.patch.object(main, "_build_live_block", side_effect=RuntimeError("boom")):
                run_seven(RUN0 + 14 * DAY + 3600)
                self.assertEqual(w.updater.measurement_status, "degraded")
            with mock.patch.object(ry, "stake_payload", side_effect=RuntimeError("stake boom")):
                run_seven(RUN0 + 14 * DAY + 7200)
                self.assertEqual(w.updater.measurement_status, "degraded")

            # Day 15 (6 days after expansion): 6-8d window picks day 9's complete 7-chain snapshot -> fresh!
            fresh_doc = run_seven(RUN0 + 15 * DAY)
            self.assertEqual(w.updater.measurement_status, "fresh")
            self.assertEqual(fresh_doc["apySource"], "measured-7d")
            self.assertFalse(fresh_doc["stale"])
            self.assertTrue(fresh_doc["live"]["trailing"]["7d"]["complete"])
            self.assertGreater(fresh_doc["apyPct"], before["apyPct"])

    def test_epoch_rate_prefers_matching_chain_set_near_boundary(self):
        start, end = RUN0 + 7 * DAY, RUN0 + 14 * DAY
        g = f"8453:{'0x' + 'a1' * 20}"
        h_3ch = {"schemaVersion": 2, "complete": True, "unread": [], "asOf": start,
                 "chains": [8453, 1, 4663], "units": {f"8453:{USDC}": 6},
                 "gauges": {g: {"rawFees": {USDC: "1000000"}, "rawIncentives": {}}}}
        h_7ch_start = {"schemaVersion": 2, "complete": True, "unread": [], "asOf": start + 3600,
                       "chains": list(pe.DEFAULT_REQUIRED_CHAINS), "units": {f"8453:{USDC}": 6},
                       "gauges": {g: {"rawFees": {USDC: "1000000"}, "rawIncentives": {}}}}
        h_7ch_end = {"schemaVersion": 2, "complete": True, "unread": [], "asOf": end,
                     "chains": list(pe.DEFAULT_REQUIRED_CHAINS), "units": {f"8453:{USDC}": 6},
                     "gauges": {g: {"rawFees": {USDC: "8000000"}, "rawIncentives": {}}}}
        rate = pe.epoch_rate([h_3ch, h_7ch_start, h_7ch_end], start, end, lambda cid, t: 1.0)
        self.assertIsNotNone(rate)
        self.assertEqual(rate["from"], start + 3600)
        self.assertEqual(rate["to"], end)

        # Audit R2: completed 3-chain epoch must NOT be dropped if 7-chain expansion lands 30m after `end`
        # while a 3-chain snapshot exists 1h before `end`.
        h_3ch_end = {"schemaVersion": 2, "complete": True, "unread": [], "asOf": end - 3600,
                     "chains": [8453, 1, 4663], "units": {f"8453:{USDC}": 6},
                     "gauges": {g: {"rawFees": {USDC: "8000000"}, "rawIncentives": {}}}}
        h_7ch_after = {"schemaVersion": 2, "complete": True, "unread": [], "asOf": end + 1800,
                       "chains": list(pe.DEFAULT_REQUIRED_CHAINS), "units": {f"8453:{USDC}": 6},
                       "gauges": {g: {"rawFees": {USDC: "9000000"}, "rawIncentives": {}}}}
        rate_pre = pe.epoch_rate([h_3ch, h_3ch_end, h_7ch_after], start, end, lambda cid, t: 1.0)
        self.assertIsNotNone(rate_pre)
        self.assertEqual(rate_pre["from"], start)
        self.assertEqual(rate_pre["to"], end - 3600)

    def test_dropping_a_chain_never_counts_as_chain_expansion(self):
        cur = {
            "asOf": RUN0 + 10 * DAY, "chains": [8453, 1], "units": {f"8453:{USDC}": 6},
            "gauges": {f"8453:{'0x' + 'a1' * 20}": {"rawFees": {USDC: "2000000"}, "rawIncentives": {}}},
        }
        snap = {
            "asOf": RUN0 + 3 * DAY, "chains": [8453, 1, 4663], "units": {f"8453:{USDC}": 6},
            "gauges": {f"8453:{'0x' + 'a1' * 20}": {"rawFees": {USDC: "1000000"}, "rawIncentives": {}}},
        }
        d = pe.window_delta(cur, snap, lambda cid, t: 1.0)
        self.assertTrue(d["partial"])
        self.assertFalse(d["chainExpansion"])
        reason = ry.measured_unavailable_reason({
            "stale": False, "readComplete": True, "elapsedDays": 10.0,
            "trailing": {"7d": {"partial": True, "complete": False}},
        })
        self.assertNotIn("chain set expanded", reason)


if __name__ == "__main__":
    unittest.main()
