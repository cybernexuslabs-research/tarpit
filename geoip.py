import requests as _req
from functools import lru_cache

_FIELDS = "status,country,regionName,city,isp,org,proxy,hosting,query"


@lru_cache(maxsize=2048)
def get_geo(ip: str) -> dict:
    """Return GeoIP enrichment for an IP address. Results are cached."""
    if not ip or ip in ("127.0.0.1", "::1", "localhost", ""):
        return {"country": "localhost"}
    try:
        r = _req.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": _FIELDS},
            timeout=2,
        )
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                data.pop("status", None)
                return data
    except Exception:
        pass
    return {}
