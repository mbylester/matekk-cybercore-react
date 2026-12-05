#!/usr/bin/env python3
"""Deliberately vulnerable web target for an isolated MATEKK CyberCore lab.

AUTHORIZED LAB USE ONLY. This app uses synthetic data, has no real users, and
must never be exposed to an untrusted network or the public internet.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOG = REPO_ROOT / "collector" / "data" / "web-access-lab.jsonl"

SESSIONS: dict[str, str] = {}
SESSION_LOCK = threading.Lock()
LOG_LOCK = threading.Lock()
DB_LOCK = threading.Lock()

ORG_PAGES = {
    "/about": ("About", "Synthetic company profile for lab use only."),
    "/team": ("Team", "No real employee data is stored in this lab target."),
    "/careers": ("Careers", "Synthetic job postings."),
    "/contact": ("Contact", "lab@example.invalid"),
    "/locations": ("Locations", "Synthetic office list: Manila, Sydney."),
    "/offices": ("Offices", "Synthetic office list: Manila, Sydney."),
    "/partners": ("Partners", "Synthetic partner names."),
    "/suppliers": ("Suppliers", "Synthetic supplier names."),
    "/leadership": ("Leadership", "Synthetic leadership names."),
}

INFO_PAGES = {
    "/server-status": ("Server status", "lab-web 0.1 | uptime: synthetic | requests/sec: 42"),
    "/server-info": ("Server info", "Python stdlib HTTP server | lab build 0.1"),
    "/version": ("Version", "lab-web 0.1 (synthetic)"),
    "/phpinfo.php": ("phpinfo", "PHP Version => 8.1.0-lab (synthetic)"),
    "/actuator/env": ("Actuator env", "{\"APP_ENV\":\"lab\",\"DB_PASSWORD\":\"synthetic\"}"),
    "/api/v1/info": ("API info", "{\"service\":\"lab-web\",\"version\":\"0.1\"}"),
}


def build_users_db() -> sqlite3.Connection:
    """In-memory user store. The login query is intentionally unsafe."""
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE users "
        "(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
    )
    conn.executemany(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        [
            ("admin", "admin123", "administrator"),
            ("analyst", "password123", "analyst"),
            ("guest", "guest", "viewer"),
        ],
    )
    conn.commit()
    return conn


def escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def page(title: str, body: str) -> bytes:
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{escape(title)}</title></head><body>"
        f"<h1>{escape(title)}</h1>{body}"
        "<hr><small>Synthetic MATEKK CyberCore lab target - authorized use only.</small>"
        "</body></html>"
    ).encode("utf-8")


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "lab-web/0.1"

    users_db: sqlite3.Connection
    log_path: Path
    hostname: str
    trust_proxy_headers: bool = False

    def log_message(self, _format: str, *_args: object) -> None:
        """Access events are written as JSONL, not to stderr."""

    def client_ip(self) -> str:
        """Return the best-known client address.

        Behind a reverse proxy or tunnel the socket peer is the proxy, so use
        the proxy's client-IP header when explicitly enabled. Direct callers
        can spoof these headers, which is acceptable for this isolated lab.
        """
        if self.trust_proxy_headers:
            for header in ("CF-Connecting-IP", "X-Real-IP"):
                value = self.headers.get(header, "").strip()
                if value:
                    return value
            forwarded = self.headers.get("X-Forwarded-For", "")
            if forwarded:
                first = forwarded.split(",", 1)[0].strip()
                if first:
                    return first
        return self.client_address[0]

    def session_user(self) -> str | None:
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        token = cookie.get("lab_session")
        if token is None:
            return None
        with SESSION_LOCK:
            return SESSIONS.get(token.value)

    def respond(
        self,
        status: int,
        body: bytes,
        content_type: str = "text/html; charset=utf-8",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def write_access_record(self, method: str, path: str, status: int,
                            size: int, user: str | None,
                            form_data: str | None = None,
                            request_body: str | None = None,
                            cookie: str | None = None) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "source": "web_server",
            "source_type": "web_server",
            "hostname": self.hostname,
            "remote_addr": self.client_ip(),
            "request": f"{method} {path} HTTP/1.1",
            "url": path,
            "status": status,
            "http_status": status,
            "bytes": size,
            "user_agent": self.headers.get("User-Agent", "-"),
            "user": user or "-",
            "message": f"lab-web {method} {path} returned {status}",
        }
        if form_data:
            record["form_data"] = form_data[:512]
        if request_body:
            record["request_body"] = request_body[:512]
        if cookie:
            record["cookie"] = cookie[:512]
        line = json.dumps(record, separators=(",", ":")) + "\n"
        with LOG_LOCK:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()

    def dispatch(self, method: str) -> None:
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query, keep_blank_values=True)
        user = self.session_user()
        status = 200
        body = b""
        headers: dict[str, str] = {}
        content_type = "text/html; charset=utf-8"
        form_data: str | None = None
        request_body = ""
        if method == "POST":
            request_body = (
                self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
                .decode("utf-8", errors="replace")
            )
        cookie = self.headers.get("Cookie", "")

        if method == "POST" and path == "/login":
            form = parse_qs(request_body, keep_blank_values=True)
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            form_data = "&".join(
                f"{key}={value}"
                for key, values in form.items()
                for value in values
            )
            # Intentional SQL injection: values are concatenated into the query.
            sql = (
                "SELECT username, role FROM users "
                f"WHERE username='{username}' AND password='{password}'"
            )
            row = None
            try:
                with DB_LOCK:
                    row = self.users_db.execute(sql).fetchone()
            except sqlite3.Error:
                row = None
            if row:
                token = uuid.uuid4().hex
                with SESSION_LOCK:
                    SESSIONS[token] = row[0]
                user = row[0]
                headers["Set-Cookie"] = (
                    f"lab_session={token}; Path=/; HttpOnly; SameSite=Lax"
                )
                status = 200
                body = page(
                    "Signed in",
                    f"<p>Welcome, {escape(row[0])} ({escape(row[1])}).</p>"
                    "<p><a href='/admin'>Open admin area</a></p>",
                )
            else:
                status = 401
                body = page(
                    "Login failed",
                    "<p>Invalid credentials. <a href='/login'>Try again</a>.</p>",
                )
        elif method == "POST" and path == "/api/login":
            try:
                payload = json.loads(request_body or "{}")
            except (ValueError, TypeError):
                payload = {}
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            # Same intentional SQL injection, reached through a JSON body.
            sql = (
                "SELECT username, role FROM users "
                f"WHERE username='{username}' AND password='{password}'"
            )
            row = None
            try:
                with DB_LOCK:
                    row = self.users_db.execute(sql).fetchone()
            except sqlite3.Error:
                row = None
            content_type = "application/json"
            if row:
                token = uuid.uuid4().hex
                with SESSION_LOCK:
                    SESSIONS[token] = row[0]
                user = row[0]
                headers["Set-Cookie"] = (
                    f"lab_session={token}; Path=/; HttpOnly; SameSite=Lax"
                )
                status = 200
                body = json.dumps(
                    {"status": "ok", "user": row[0], "role": row[1]}
                ).encode()
            else:
                status = 401
                body = json.dumps(
                    {"status": "error", "message": "invalid credentials"}
                ).encode()
        elif path == "/login":
            body = page(
                "Sign in",
                "<form method='post' action='/login'>"
                "<label>Username <input name='username' autocomplete='off'></label><br>"
                "<label>Password <input name='password' type='password'></label><br>"
                "<button type='submit'>Sign in</button></form>",
            )
        elif path == "/logout":
            token = None
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            if cookie.get("lab_session"):
                token = cookie["lab_session"].value
            with SESSION_LOCK:
                if token:
                    SESSIONS.pop(token, None)
            user = None
            headers["Set-Cookie"] = "lab_session=; Path=/; Max-Age=0"
            body = page("Signed out", "<p><a href='/login'>Sign in again</a></p>")
        elif path == "/admin":
            if user:
                body = page(
                    "Admin area",
                    "<p>Synthetic internal area. Lab flag: "
                    "<code>LAB{web-telemetry-connected}</code></p>"
                    "<p>Only a session created by <a href='/login'>/login</a> can "
                    "see this page.</p>",
                )
            else:
                status = 401
                body = page(
                    "Unauthorized",
                    "<p>You need a session. <a href='/login'>Sign in</a>.</p>",
                )
        elif path == "/search":
            term = query.get("q", [""])[0]
            # Intentional reflected XSS: the term is not escaped.
            body = page(
                "Search",
                "<form method='get' action='/search'>"
                f"<input name='q' value='{term}'>"
                "<button type='submit'>Search</button></form>"
                f"<p>Results for: {term}</p>",
            )
        elif path == "/" or path == "/index.html":
            body = page(
                "Lab web target",
                "<p>This is a synthetic target for authorized Kali VM practice. "
                "Every request is written to the CyberCore web-access log.</p>"
                "<ul>"
                "<li><a href='/login'>Login</a> (weak credentials and SQL injection)</li>"
                "<li><a href='/admin'>Admin area</a> (session required)</li>"
                "<li><a href='/search?q=lab'>Search</a> (reflects input)</li>"
                "<li><a href='/robots.txt'>robots.txt</a></li>"
                "<li><a href='/health'>Health</a></li>"
                "</ul>",
            )
        elif path == "/health":
            body = json.dumps({"status": "ok", "host": self.hostname}).encode()
            self.respond(200, body, "application/json")
            self.write_access_record(method, self.path, 200, len(body), user)
            return
        elif path == "/robots.txt":
            body = (
                "User-agent: *\n"
                "Disallow: /admin\n"
                "Disallow: /.env\n"
                "Disallow: /wp-login.php\n"
                "Disallow: /server-status\n"
            ).encode("utf-8")
            self.respond(200, body, "text/plain; charset=utf-8")
            self.write_access_record(method, self.path, 200, len(body), user)
            return
        elif path == "/.env":
            body = (
                "APP_ENV=lab\n"
                "APP_DEBUG=true\n"
                "DB_PASSWORD=synthetic-not-real\n"
                "API_TOKEN=lab-only-token\n"
            ).encode("utf-8")
            self.respond(200, body, "text/plain; charset=utf-8")
            self.write_access_record(method, self.path, 200, len(body), user)
            return
        elif path == "/wp-login.php":
            body = page(
                "WP login (synthetic)",
                "<form method='post' action='/login'>"
                "<input name='username' placeholder='username'>"
                "<input name='password' type='password' placeholder='password'>"
                "<button type='submit'>Log In</button></form>",
            )
        elif path in INFO_PAGES:
            title, detail = INFO_PAGES[path]
            body = page(title, f"<pre>{escape(detail)}</pre>")
        elif path in ORG_PAGES:
            title, detail = ORG_PAGES[path]
            body = page(title, f"<p>{escape(detail)}</p>")
        else:
            status = 404
            body = page("Not found", "<p>The requested resource was not found.</p>")

        if not isinstance(body, bytes):
            body = str(body).encode("utf-8")
        self.respond(status, body, content_type=content_type, headers=headers)
        self.write_access_record(method, self.path, status, len(body), user,
                                 form_data=form_data, request_body=request_body,
                                 cookie=cookie)

    def do_GET(self) -> None:
        self.dispatch("GET")

    def do_HEAD(self) -> None:
        self.dispatch("HEAD")

    def do_POST(self) -> None:
        self.dispatch("POST")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=os.getenv("LAB_WEB_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("LAB_WEB_PORT", "8088")))
    parser.add_argument("--log", type=Path, default=Path(os.getenv("LAB_WEB_LOG", str(DEFAULT_LOG))))
    parser.add_argument("--hostname", default=os.getenv("LAB_WEB_HOSTNAME", "LAB-WEB-01"))
    parser.add_argument(
        "--trust-proxy-headers",
        action="store_true",
        default=os.getenv("LAB_WEB_TRUST_PROXY_HEADERS", "").lower()
        in {"1", "true", "yes", "on"},
        help="Trust CF-Connecting-IP / X-Forwarded-For for remote_addr",
    )
    args = parser.parse_args()

    LabHandler.users_db = build_users_db()
    LabHandler.log_path = args.log.resolve()
    LabHandler.hostname = args.hostname
    LabHandler.trust_proxy_headers = args.trust_proxy_headers
    LabHandler.log_path.parent.mkdir(parents=True, exist_ok=True)

    server = ThreadingHTTPServer((args.host, args.port), LabHandler)
    server.daemon_threads = True
    print(f"Lab web target listening on http://{args.host}:{args.port}")
    print(f"Access log: {LabHandler.log_path}")
    print("Authorized lab use only. Stop with Ctrl+C.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
