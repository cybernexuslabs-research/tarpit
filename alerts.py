import threading
from datetime import datetime, timedelta

import requests

from config import SLACK_WEBHOOK_URL, ALERT_COOLDOWN

# Dedup tracker: (ip, event_type) -> last alert time
_dedup: dict = {}
_lock = threading.Lock()


def _cooldown_ok(ip: str, event_type: str, seconds: int = None) -> bool:
    """Returns True if we should send an alert (not in cooldown)."""
    seconds = seconds if seconds is not None else ALERT_COOLDOWN
    key = (ip, event_type)
    now = datetime.utcnow()
    with _lock:
        last = _dedup.get(key)
        if last is None or (now - last) > timedelta(seconds=seconds):
            _dedup[key] = now
            return True
    return False


def _post(payload: dict) -> None:
    try:
        requests.post(SLACK_WEBHOOK_URL, json=payload, timeout=5)
    except Exception:
        pass


def send_slack(event_type: str, event_data: dict, color: str = "#ff0000", always: bool = False) -> None:
    """
    Send a Slack alert.
    - always=True bypasses cooldown (use for credentials and canary exposures).
    - always=False respects ALERT_COOLDOWN per (ip, event_type).
    """
    if not SLACK_WEBHOOK_URL:
        return

    ip = event_data.get("ip", "unknown")

    if not always and not _cooldown_ok(ip, event_type):
        return

    geo = event_data.get("geo", {})
    location = ", ".join(filter(None, [
        geo.get("city"), geo.get("regionName"), geo.get("country")
    ])) or "Unknown"
    isp = geo.get("isp") or geo.get("org") or "Unknown"
    is_proxy   = geo.get("proxy", False)
    is_hosting = geo.get("hosting", False)

    fields = [
        {"title": "IP",           "value": ip,                                          "short": True},
        {"title": "Location",     "value": location,                                    "short": True},
        {"title": "ISP",          "value": isp,                                         "short": True},
        {"title": "Proxy/VPN",    "value": "YES" if is_proxy else "No",                 "short": True},
        {"title": "Hosting/DC",   "value": "YES" if is_hosting else "No",               "short": True},
        {"title": "Path",         "value": event_data.get("path", "?"),                 "short": True},
        {"title": "User Agent",   "value": (event_data.get("user_agent") or "?")[:120], "short": False},
    ]

    if "username" in event_data:
        fields.append({"title": "Username", "value": event_data["username"] or "(empty)", "short": True})
    if "password" in event_data:
        fields.append({"title": "Password", "value": event_data["password"] or "(empty)", "short": True})
    if event_data.get("bot_field_filled"):
        fields.append({"title": "Bot Detected", "value": "YES — honeytoken filled", "short": True})
    if event_data.get("scanner"):
        fields.append({"title": "Scanner", "value": f"YES — {event_data.get('hit_count')} hits in window", "short": True})

    payload = {
        "attachments": [{
            "color": color,
            "title": f":warning: [TarPit] {event_type}",
            "fields": fields,
            "footer": "TarPit Honeypot",
            "ts": int(datetime.utcnow().timestamp()),
        }]
    }

    t = threading.Thread(target=_post, args=(payload,), daemon=True)
    t.start()
