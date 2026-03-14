import threading
from collections import defaultdict
from datetime import datetime, timedelta

from config import SCANNER_THRESHOLD, SCANNER_WINDOW

_lock = threading.Lock()
_hits: dict = defaultdict(list)


def record_hit(ip: str) -> int:
    """Record a request from this IP. Returns hit count within the current window."""
    now = datetime.utcnow()
    cutoff = now - timedelta(seconds=SCANNER_WINDOW)
    with _lock:
        _hits[ip] = [t for t in _hits[ip] if t > cutoff]
        _hits[ip].append(now)
        return len(_hits[ip])


def is_scanner(ip: str) -> bool:
    """Return True if this IP has exceeded the scanner threshold."""
    now = datetime.utcnow()
    cutoff = now - timedelta(seconds=SCANNER_WINDOW)
    with _lock:
        recent = [t for t in _hits[ip] if t > cutoff]
        return len(recent) >= SCANNER_THRESHOLD
