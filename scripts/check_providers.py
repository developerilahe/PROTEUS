import os
import httpx
from dotenv import load_dotenv

load_dotenv(".env", override=True)

PROBES = [
    (
        "DOMSCAN_API_KEY",
        lambda k: httpx.get(
            "https://domscan.net/v1/credits",
            headers={"x-api-key": k, "User-Agent": "PROTEUS/1.0"},
            timeout=5.0,
        ),
    ),
    (
        "GEMINI_API_KEY",
        lambda k: httpx.get(
            "https://generativelanguage.googleapis.com/v1beta/models",
            params={"key": k},
            timeout=5.0,
        ),
    ),
    (
        "IPINFO_TOKEN",
        lambda k: httpx.get(
            "https://api.ipinfo.io/lite/8.8.8.8",
            headers={
                "User-Agent": "PROTEUS/1.0",
                "Authorization": f"Bearer {k}",
            },
            timeout=5.0,
        ),
    ),
    (
        "ABUSEIPDB_API_KEY",
        lambda k: httpx.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": "8.8.8.8", "maxAgeInDays": 90},
            headers={"Key": k, "Accept": "application/json", "User-Agent": "PROTEUS/1.0"},
            timeout=5.0,
        ),
    ),
    (
        "OTX_API_KEY",
        lambda k: httpx.get(
            "https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general",
            headers={"X-OTX-API-KEY": k, "User-Agent": "PROTEUS/1.0"},
            timeout=5.0,
        ),
    ),
]


def main() -> None:
    for env_name, probe in PROBES:
        key = os.getenv(env_name, "").strip()
        if not key:
            print(f"{env_name}: SKIPPED (empty)")
            continue
        try:
            resp = probe(key)
            print(f"{env_name}: HTTP {resp.status_code}")
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            # Exception text can contain request URLs or headers; never print it.
            print(f"{env_name}: FAIL ({type(exc).__name__})")


if __name__ == "__main__":
    main()
