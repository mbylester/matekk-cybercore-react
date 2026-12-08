from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen
import json
import logging
import os
from pathlib import Path
import sqlite3
from threading import Lock
import time
from urllib.error import HTTPError, URLError


DB_PATH = "/tmp/web-lab.sqlite"
ACCESS_LOG_PATH = Path(
    os.getenv("WEB_ACCESS_LOG", "collector/data/web-access-web-lab.jsonl")
)
ACCESS_LOG_LOCK = Lock()
LOGGER = logging.getLogger(__name__)


def init_database():
    connection = sqlite3.connect(DB_PATH)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)"
    )
    if connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        connection.executemany(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            [("admin", "lab-admin-password"), ("analyst", "lab-password")],
        )
    connection.commit()
    connection.close()


def is_sqli(value):
    text = value.casefold()
    patterns = (
        "union select",
        "or 1=1",
        "' or '",
        "1' or",
        "information_schema",
        "sleep(",
        "benchmark(",
        "/*",
        "--",
        "xp_cmdshell",
    )
    return any(pattern in text for pattern in patterns)


def send_sqli_event(value, path, client_ip):
    siem_url = os.getenv("SIEM_URL", "")
    siem_key = os.getenv("SIEM_KEY", "")
    if not siem_url or not siem_key:
        LOGGER.error("Cannot forward SQLi event because SIEM_URL or SIEM_KEY is unset")
        return False

    payload = {
        "timestamp": time.time(),
        "source": "firewall",
        "source_type": "firewall",
        "platform": "generic",
        "channel": "web_lab",
        "hostname": os.getenv("HOSTNAME", "web-lab"),
        "event_type": "modsec_waf_alert",
        "synthetic": False,
        "source_ip": client_ip,
        "url": path,
        "log": (
            "MODSEC_WAF_ALERT runtime_tamper=true "
            "rules=942100,942490 "
            "msg=SQL Injection Attack Detected via libinjection "
            f"payload={value[:240]}"
        ),
    }
    request = Request(
        siem_url,
        data=json.dumps([payload]).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-API-Key": siem_key,
            "agent-id": os.getenv("AGENT_ID", "web-lab"),
            "hostname": os.getenv("HOSTNAME", "web-lab"),
        },
        method="POST",
    )
    for attempt in range(3):
        try:
            with urlopen(request, timeout=2) as response:
                response.read()
            return True
        except HTTPError as error:
            error.close()
            if error.code < 500 or attempt == 2:
                LOGGER.error(
                    "CyberCore rejected SQLi event forwarding with HTTP %s",
                    error.code,
                )
                return False
        except (URLError, TimeoutError) as error:
            if attempt == 2:
                LOGGER.error(
                    "Could not forward SQLi event to CyberCore after %s attempts: %s",
                    attempt + 1,
                    error,
                )
                return False

        if attempt < 2:
            LOGGER.warning(
                "CyberCore is not ready for SQLi event forwarding; retrying (%s/3)",
                attempt + 1,
            )
            time.sleep(0.25 * (2**attempt))


def query_users_vulnerable(value):
    connection = sqlite3.connect(DB_PATH)
    try:
        query = f"SELECT id, username FROM users WHERE username = '{value}'"
        rows = connection.execute(query).fetchall()
    finally:
        connection.close()
    return [{"id": row[0], "username": row[1]} for row in rows]


def append_web_access_log(event):
    try:
        ACCESS_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with ACCESS_LOG_LOCK:
            with ACCESS_LOG_PATH.open("a", encoding="utf-8") as access_log:
                access_log.write(json.dumps(event, separators=(",", ":")) + "\n")
    except OSError:
        LOGGER.exception("Unable to write web access log to %s", ACCESS_LOG_PATH)


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, value):
        body = json.dumps(value).encode("utf-8")
        self._access_log_bytes = len(body)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_request(self, code="-", size="-"):
        super().log_request(code, size)
        status = int(code) if str(code).isdigit() else None
        append_web_access_log(
            {
                "timestamp": time.time(),
                "source": "web_server",
                "source_type": "web_server",
                "platform": "generic",
                "hostname": os.getenv("HOSTNAME", "web-lab"),
                "channel": "web_lab",
                "event_type": "web_access",
                "remote_addr": self.client_address[0],
                "request": f"{self.command} {self.path} {self.request_version}",
                "method": self.command,
                "url": self.path,
                "status": status,
                "bytes": getattr(self, "_access_log_bytes", None),
                "user_agent": self.headers.get("User-Agent"),
            }
        )

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        q = params.get("q", [""])[0]
        username = params.get("username", [""])[0]

        value = q or username
        if value:
            response = {}
            if is_sqli(value):
                response["alert_forwarded"] = send_sqli_event(
                    value, parsed.path, self.client_address[0]
                )
            response["users"] = query_users_vulnerable(value)
            self.send_json(200, response)
            return

        self.send_json(
            200,
            {
                "lab": "CyberCore vulnerable web",
                "endpoints": [
                    "/search?q=normal",
                    "/login?username=admin",
                ],
                "authorization": "Loopback-only, authorized testing",
            },
        )


if __name__ == "__main__":
    init_database()
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
