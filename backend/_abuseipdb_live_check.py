"""Temporary live check for the AbuseIPDB service path (not committed)."""
import asyncio
import json

from app.core.config import ABUSEIPDB_API_KEY
from app.services import threat_intel

ACTOR = {"sub": "test-analyst", "preferred_username": "automated-test"}


def summary(result):
    keys = ("source", "confidence", "lookedUpAt", "expiresAt", "cached")
    return {k: result.get(k) for k in keys}


async def main():
    print("API key configured:", bool(ABUSEIPDB_API_KEY))

    first = await threat_intel.lookup_abuseipdb("8.8.8.8", ACTOR)
    print("FIRST LOOKUP:", json.dumps(summary(first), indent=2))
    print("EVIDENCE:", json.dumps(first.get("evidence"), indent=2))

    second = await threat_intel.lookup_abuseipdb("8.8.8.8", ACTOR)
    print(
        "SECOND LOOKUP cached:",
        second.get("cached"),
        "| identical lookedUpAt:",
        second.get("lookedUpAt") == first.get("lookedUpAt"),
        "| identical expiresAt:",
        second.get("expiresAt") == first.get("expiresAt"),
    )

    constructions = []
    original = threat_intel.httpx.AsyncClient

    class TrapClient:
        def __init__(self, *args, **kwargs):
            constructions.append((args, kwargs))
            raise AssertionError("privacy gate failed: external client was created")

    threat_intel.httpx.AsyncClient = TrapClient
    try:
        await threat_intel.lookup_abuseipdb("10.1.2.3", ACTOR)
        print("PRIVATE IP: NOT REJECTED (FAIL)")
    except Exception as exc:  # noqa: BLE001 - surface the real error type
        print(
            "PRIVATE IP:",
            type(exc).__name__,
            getattr(exc, "status_code", None),
            getattr(exc, "detail", str(exc)),
        )
    finally:
        threat_intel.httpx.AsyncClient = original
    print("EXTERNAL CLIENTS CREATED FOR PRIVATE IP:", len(constructions))


asyncio.run(main())
