"""Send periodic inventory heartbeats for an enrolled MATEKK agent."""
import json
import os
import platform
import ssl
import time
from urllib.error import URLError
from urllib.request import Request, urlopen


def _collector_host() -> str:
    explicit = (os.environ.get("COLLECTOR_HOST") or "").strip()
    if explicit:
        return explicit
    host = (os.environ.get("SIEM_HOST") or "").strip()
    port = (os.environ.get("SIEM_PORT") or "").strip()
    if host and port:
        return f"{host}:{port}"
    return host


def _ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=os.environ.get("SIEM_CA_CERT") or None)
    cert = os.environ.get("SIEM_CLIENT_CERT") or ""
    key = os.environ.get("SIEM_CLIENT_KEY") or ""
    if cert:
        context.load_cert_chain(certfile=cert, keyfile=key or None)
    if os.environ.get("SIEM_TLS_VERIFY", "on").lower() in {"off", "0", "false", "no"}:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def main() -> None:
    host = os.environ["SIEM_HOST"]
    port = os.environ.get("SIEM_PORT", "8001")
    scheme = os.environ.get("SIEM_SCHEME") or ("https" if port == "443" else "http")
    url = f"{scheme}://{host}:{port}/api/agents/heartbeat"
    token = os.environ["AGENT_KEY"]
    agent_version = os.environ.get("FLUENT_BIT_VERSION", "fluent-bit")
    interval = int(os.environ.get("HEARTBEAT_INTERVAL_SECONDS", "30"))
    collector_host = _collector_host()
    context = _ssl_context() if scheme == "https" else None
    while True:
        payload = {"os": f"{platform.system()} {platform.release()}", "version": agent_version}
        if collector_host:
            payload["collector_host"] = collector_host
        body = json.dumps(payload).encode()
        request = Request(url, data=body, headers={"X-Agent-Key": token, "Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=10, context=context):
                pass
        except (OSError, URLError):
            pass
        time.sleep(max(10, interval))


if __name__ == "__main__":
    main()
