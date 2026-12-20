"""Send periodic inventory heartbeats for an enrolled MATEKK agent."""
import json
import os
import platform
import time
from urllib.error import URLError
from urllib.request import Request, urlopen


def main() -> None:
    host = os.environ["SIEM_HOST"]
    port = os.environ.get("SIEM_PORT", "8001")
    scheme = os.environ.get("SIEM_SCHEME") or ("https" if port == "443" else "http")
    url = f"{scheme}://{host}:{port}/api/agents/heartbeat"
    token = os.environ["AGENT_KEY"]
    agent_version = os.environ.get("FLUENT_BIT_VERSION", "fluent-bit")
    interval = int(os.environ.get("HEARTBEAT_INTERVAL_SECONDS", "30"))
    while True:
        body = json.dumps({"os": f"{platform.system()} {platform.release()}", "version": agent_version}).encode()
        request = Request(url, data=body, headers={"X-Agent-Key": token, "Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=10):
                pass
        except (OSError, URLError):
            pass
        time.sleep(max(10, interval))


if __name__ == "__main__":
    main()
