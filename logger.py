import json
import logging
import os
from datetime import datetime

from config import LOG_DIR

os.makedirs(LOG_DIR, exist_ok=True)


def _make_logger(name: str) -> logging.Logger:
    log = logging.getLogger(name)
    log.setLevel(logging.INFO)
    if not log.handlers:
        h = logging.FileHandler(os.path.join(LOG_DIR, f"{name}.log"))
        h.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(h)
        log.propagate = False
    return log


credential_logger = _make_logger("credentials")
probe_logger      = _make_logger("probes")
api_logger        = _make_logger("api_hits")
admin_logger      = _make_logger("admin_hits")
general_logger    = _make_logger("general")
canary_logger     = _make_logger("canary_tokens")


def get_ip(request) -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or ""


def log_event(logger: logging.Logger, event_type: str, request, extra: dict = None) -> dict:
    from geoip import get_geo

    ip = get_ip(request)
    entry = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "event": event_type,
        "ip": ip,
        "method": request.method,
        "path": request.path,
        "query": request.query_string.decode("utf-8", errors="replace"),
        "user_agent": request.headers.get("User-Agent", ""),
        "referer": request.headers.get("Referer", ""),
        "content_type": request.content_type or "",
        "geo": get_geo(ip),
    }

    if extra:
        entry.update(extra)

    logger.info(json.dumps(entry))
    return entry
