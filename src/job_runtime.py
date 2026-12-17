"""Bounded cron execution and credential-safe diagnostics."""
import logging
import os
import re
import signal
from contextlib import contextmanager
from urllib.parse import parse_qsl, urlsplit

_HEX_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SENSITIVE_ENV_SUFFIXES = ("_RPC_URL", "_API_KEY", "_TOKEN", "_SECRET", "WEBHOOK_URL")


class JobDeadlineExceeded(BaseException):
    """Must escape broad per-phase Exception handlers."""


@contextmanager
def job_deadline(seconds):
    if seconds <= 0:
        raise ValueError("MAX_JOB_SECONDS must be positive")
    previous = signal.getsignal(signal.SIGALRM)
    def expire(signum, frame):
        raise JobDeadlineExceeded("Chain-processing job deadline exceeded")
    signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _env_secret_tokens():
    """Extract literal secret tokens from configured RPC URLs and credential env vars (never EVM addresses)."""
    tokens = set()
    for key, raw in os.environ.items():
        if not raw or not any(key.upper().endswith(s) for s in _SENSITIVE_ENV_SUFFIXES):
            continue
        val = raw.strip()
        if not val:
            continue
        if val.startswith(("http://", "https://")):
            try:
                parsed = urlsplit(val)
            except ValueError:
                continue
            if parsed.password and len(parsed.password) >= 8:
                tokens.add(parsed.password)
            for seg in parsed.path.split("/"):
                if len(seg) >= 12 and not _HEX_ADDRESS_RE.match(seg):
                    tokens.add(seg)
            for _, qv in parse_qsl(parsed.query, keep_blank_values=False):
                if len(qv) >= 10 and not _HEX_ADDRESS_RE.match(qv):
                    tokens.add(qv)
        elif len(val) >= 12 and not _HEX_ADDRESS_RE.match(val):
            tokens.add(val)
    return sorted(tokens, key=len, reverse=True)


def redact(text):
    out = str(text)
    for tok in _env_secret_tokens():
        if tok in out:
            out = out.replace(tok, "[redacted]")
    out = re.sub(r"https?://[^\s\"'<>)]+", "[URL redacted]", out)
    out = re.sub(r"(?i)Bearer\s+[^\s\"'<>)]+", "Bearer [redacted]", out)
    # urllib3 MaxRetryError / ConnectionError logs scheme-less "with url: /v2/<key>"
    out = re.sub(r"(?i)(with url:\s+)[^\s\"'<>)]+", r"\1[path redacted]", out)
    out = re.sub(r"(?i)/(?:v[23]|api(?:-key)?)/[A-Za-z0-9_~.-]{8,}", "/[path redacted]", out)
    out = re.sub(r"(?i)(?<![/\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?/[^\s\"'<>)]+", "[URL redacted]", out)
    return out


def redact_value(value):
    if isinstance(value, dict):
        return {key: redact_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return redact(value) if isinstance(value, str) else value


class RedactingFormatter(logging.Formatter):
    def format(self, record):
        return redact(super().format(record))
