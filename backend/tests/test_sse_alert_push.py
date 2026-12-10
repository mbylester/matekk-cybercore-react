import asyncio

from app.api.routes import dashboard
from app.repositories import database


def test_broadcast_threadsafe_enqueues_event_on_active_loop():
    async def _run():
        q = asyncio.Queue()
        dashboard._stream_clients.add(q)
        dashboard._stream_loop = asyncio.get_running_loop()
        try:
            database._notify_alert_created({"rule_id": 6035, "hostname": "waf", "source_ip": "198.51.100.77"})
            await asyncio.sleep(0)
            event, payload = q.get_nowait()
            assert event == "alert-update"
            assert payload["rule_id"] == 6035
            assert payload["source_ip"] == "198.51.100.77"
        finally:
            dashboard._stream_clients.discard(q)

    asyncio.run(_run())
