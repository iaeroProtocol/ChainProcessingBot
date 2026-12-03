# test_xiaero_denominator.py
# Unit tests for Staking V2 (xiAERO core totalSupply) denominator in realized_yield / main. No network.
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from web3 import Web3  # noqa: E402

import realized_yield as ry  # noqa: E402
from test_realized_yield import LEGACY_KEYS  # noqa: E402

E18 = 10 ** 18
XIAERO_CORE = "0x44D8172b95a208082327f58c5b42269d48a34847"
LEGACY_DIST = "0x781A80fA817b5a146C440F03EF8643f4aca6588A"
IAERO = ry.IAERO_ADDRESS.lower()
AERO = ry.AERO_ADDRESS.lower()
EPOCH = 1795651200


class _Call:
    def __init__(self, fn, value, seen):
        self._fn, self._value, self._seen = fn, value, seen

    def call(self, **kwargs):
        self._seen.append((self._fn, kwargs.get("block_identifier")))
        if isinstance(self._value, Exception):
            raise self._value
        return self._value


class _FakeXiCoreWeb3:
    to_checksum_address = staticmethod(Web3.to_checksum_address)

    def __init__(self, total_supply=4_873_771 * E18, staking_token=IAERO, decimals=18, legacy_staked=27_140 * E18):
        self.total_supply = total_supply
        self.staking_token = staking_token
        self.decimals = decimals
        self.legacy_staked = legacy_staked
        self.calls = []
        self.eth = self

    def contract(self, address, abi):
        addr = address.lower()
        outer = self

        class _Fns:
            def totalSupply(self):
                assert addr == XIAERO_CORE.lower(), f"unexpected totalSupply target {addr}"
                return _Call("totalSupply", outer.total_supply, outer.calls)

            def stakingToken(self):
                assert addr == XIAERO_CORE.lower(), f"unexpected stakingToken target {addr}"
                return _Call("stakingToken", outer.staking_token, outer.calls)

            def decimals(self):
                assert addr == XIAERO_CORE.lower(), f"unexpected decimals target {addr}"
                return _Call("decimals", outer.decimals, outer.calls)

            def supplySnapshotAtEpochStart(self, ep):
                return _Call("supplySnapshotAtEpochStart", outer.legacy_staked, outer.calls)

            def totalSupplyAtEpochStart(self, ep):
                return _Call("totalSupplyAtEpochStart", outer.legacy_staked, outer.calls)

            def totalStaked(self):
                return _Call("totalStaked", outer.legacy_staked, outer.calls)

            def iAERO(self):
                return _Call("iAERO", IAERO, outer.calls)

        class _C:
            functions = _Fns()

        return _C()


class _FakePriceFetcher:
    def __init__(self, aero=0.40, iaero=0.33):
        self.prices = {
            AERO: {"priceUsd": aero, "source": "llama"},
            IAERO: {"priceUsd": iaero, "source": "llama"},
        }

    def fetch_batch(self, addrs):
        return {a.lower(): self.prices[a.lower()] for a in addrs if a.lower() in self.prices}


class XiAeroDenominatorTest(unittest.TestCase):
    def test_uses_xiaero_total_supply_and_restores_sane_apy_and_tvl(self):
        w3 = _FakeXiCoreWeb3(total_supply=4_873_771 * E18, legacy_staked=27_140 * E18)
        pf = _FakePriceFetcher(aero=0.40, iaero=0.33)
        base = ry.stake_payload(
            w3, LEGACY_DIST, EPOCH, pf, lambda toks: {},
            now_ts=EPOCH + 86400, staking_core=XIAERO_CORE,
        )
        self.assertEqual(base["totalStaked_1e18"], str(4_873_771 * E18))
        self.assertEqual(base["stakedAtEpochStart_1e18"], str(4_873_771 * E18))
        self.assertEqual(base["stakingContract"], XIAERO_CORE.lower())
        self.assertEqual(base["stakingBasis"], "xiaero-total-supply")
        self.assertEqual(base["distributor"], XIAERO_CORE.lower())

        payload = ry.apply_measured(
            base, 1333.90, "measured-7d",
            {"from": EPOCH, "to": EPOCH + ry.WEEK, "days": 7.0},
            now_ts=EPOCH + ry.WEEK,
        )
        self.assertTrue(LEGACY_KEYS.issubset(payload.keys()))
        self.assertEqual(ry.sanity_problems(payload), [])
        self.assertFalse(payload["stale"])
        expected_staked_usd = 4_873_771 * 0.33
        expected_apy = 1333.90 * 365 * 0.80 / expected_staked_usd * 100
        self.assertAlmostEqual(payload["apyPct"], expected_apy, places=4)
        self.assertAlmostEqual(int(payload["tvlUSD_1e18"]) / E18, expected_staked_usd, delta=1.0)

    def test_pins_block_identifier_for_historical_epoch_reads(self):
        w3 = _FakeXiCoreWeb3(total_supply=4_500_000 * E18)
        pf = _FakePriceFetcher()
        ry.stake_payload(
            w3, LEGACY_DIST, EPOCH, pf, lambda toks: {},
            now_ts=EPOCH + 86400, staking_core=XIAERO_CORE, block_identifier=65_000_000,
        )
        self.assertEqual(
            w3.calls,
            [("stakingToken", 65_000_000), ("decimals", 65_000_000), ("totalSupply", 65_000_000)],
        )

    def test_fails_closed_on_wrong_staking_token(self):
        w3 = _FakeXiCoreWeb3(staking_token="0x000000000000000000000000000000000000dead")
        pf = _FakePriceFetcher()
        with self.assertRaisesRegex(ValueError, "stakingToken"):
            ry.stake_payload(w3, LEGACY_DIST, EPOCH, pf, lambda toks: {}, staking_core=XIAERO_CORE)

    def test_fails_closed_on_wrong_decimals(self):
        w3 = _FakeXiCoreWeb3(decimals=6)
        pf = _FakePriceFetcher()
        with self.assertRaisesRegex(ValueError, "decimals"):
            ry.stake_payload(w3, LEGACY_DIST, EPOCH, pf, lambda toks: {}, staking_core=XIAERO_CORE)

    def test_fails_closed_on_zero_total_supply(self):
        w3 = _FakeXiCoreWeb3(total_supply=0)
        pf = _FakePriceFetcher()
        base = ry.stake_payload(w3, LEGACY_DIST, EPOCH, pf, lambda toks: {}, staking_core=XIAERO_CORE)
        payload = ry.apply_measured(
            base, 1333.90, "measured-7d",
            {"from": EPOCH, "to": EPOCH + ry.WEEK, "days": 7.0},
            now_ts=EPOCH + ry.WEEK,
        )
        self.assertTrue(len(ry.sanity_problems(payload)) > 0)

    def test_legacy_distributor_path_unchanged_when_staking_core_unset(self):
        w3 = _FakeXiCoreWeb3(legacy_staked=27_140 * E18)
        pf = _FakePriceFetcher(aero=0.40, iaero=0.33)
        base = ry.stake_payload(w3, LEGACY_DIST, EPOCH, pf, lambda toks: {}, staking_core=None)
        self.assertEqual(base["totalStaked_1e18"], str(27_140 * E18))
        self.assertNotIn("stakingBasis", base)
        payload = ry.apply_measured(
            base, 1333.90, "measured-7d",
            {"from": EPOCH, "to": EPOCH + ry.WEEK, "days": 7.0},
            now_ts=EPOCH + ry.WEEK,
        )
        # Confirms reproduction of the exact 4300%+ legacy V1 sanity-guard failure!
        self.assertGreater(payload["apyPct"], 500.0)
        self.assertTrue(len(ry.sanity_problems(payload)) > 0)


if __name__ == "__main__":
    unittest.main()
