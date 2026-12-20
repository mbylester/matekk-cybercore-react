#!/usr/bin/env python3
"""Reverse proxy + JSONL access logger for OWASP Juice Shop.
Writes logs compatible with the MATEKK web-access collector.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

UPSTREAM = os.environ.get("JUICE_UPSTREAM", "http://juice-shop:3000").rstrip("/")
HOST = os.environ.get("LAB_WEB_HOST", "0.0.0.0")
PORT = int(os.environ.get("LAB_WEB_PORT", "3002"))
LOG_PATH = os.environ.get("LAB_WEB_LOG", "/app/collector/data/web-access-juice.jsonl")
HOSTNAME = os.environ.get("LAB_WEB_HOSTNAME", "JUICE-SHOP-01")
TRUST_PROXY = os.environ.get("LAB_WEB_TRUST_PROXY_HEADERS", "1").lower() in ("1", "true", "yes")

LOG_LOCK = threading.Lock()
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "proxy-connection",
    "content-length", "host",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_log(record: dict) -> None:
    line = json.dumps(record, separators=(",", ":")) + "\n"
    with LOG_LOCK:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()


class Handler(BaseHTTPRequestHandler):
    server_version = "juice-proxy/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # quiet
        return

    def client_ip(self) -> str:
        if TRUST_PROXY:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[0].strip()
        return self.client_address[0]

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _forward(self) -> None:
        method = self.command
        path = self.path
        body = self._read_body()
        req_headers = {}
        for k, v in self.headers.items():
            if k.lower() in HOP_BY_HOP:
                continue
            req_headers[k] = v
        req_headers["X-Forwarded-For"] = self.client_ip()
        req_headers["X-Forwarded-Proto"] = "http"
        req_headers["X-Forwarded-Host"] = self.headers.get("Host", "")

        upstream_url = UPSTREAM + path
        status = 502
        resp_body = b"Bad Gateway"
        resp_headers = {"Content-Type": "text/plain; charset=utf-8"}
        user = "-"
        try:
            req = Request(upstream_url, data=body if body else None, headers=req_headers, method=method)
            with urlopen(req, timeout=30) as resp:
                status = resp.status
                resp_body = resp.read()
                resp_headers = {k: v for k, v in resp.headers.items() if k.lower() not in HOP_BY_HOP}
        except HTTPError as e:
            status = e.code
            resp_body = e.read() or b""
            resp_headers = {k: v for k, v in e.headers.items() if k.lower() not in HOP_BY_HOP}
        except (URLError, TimeoutError, OSError) as e:
            resp_body = f"Upstream error: {e}".encode("utf-8", errors="ignore")

        # try to capture a username from common juice shop login payloads
        content_type = (self.headers.get("Content-Type") or "").lower()
        if body and ("json" in content_type or "urlencoded" in content_type):
            try:
                if "json" in content_type:
                    payload = json.loads(body.decode("utf-8", errors="ignore"))
                    user = str(payload.get("email") or payload.get("username") or payload.get("user") or "-")
                else:
                    from urllib.parse import parse_qs
                    qs = parse_qs(body.decode("utf-8", errors="ignore"), keep_blank_values=True)
                    user = (qs.get("email") or qs.get("username") or qs.get("user") or ["-"])[0]
            except Exception:
                pass

        record = {
            "timestamp": now_iso(),
            "source": "web_server",
            "source_type": "web_server",
            "hostname": HOSTNAME,
            "remote_addr": self.client_ip(),
            "request": f"{method} {path} HTTP/1.1",
            "url": path,
            "status": status,
            "http_status": status,
            "bytes": len(resp_body),
            "user_agent": self.headers.get("User-Agent", "-"),
            "user": user or "-",
            "message": f"juice-shop {method} {path} returned {status}",
        }
        # include body hints for detection rules (SQLi patterns etc.)
        if body:
            body_text = body.decode("utf-8", errors="ignore")[:512]
            if "json" in content_type:
                record["request_body"] = body_text
            else:
                record["form_data"] = body_text
                record["request_body"] = body_text
        cookie = self.headers.get("Cookie")
        if cookie:
            record["cookie"] = cookie[:512]

        try:
            write_log(record)
        except Exception as e:
            print(f"[juice-proxy] log write failed: {e}", file=sys.stderr)

        self.send_response(status)
        for k, v in resp_headers.items():
            try:
                self.send_header(k, v)
            except Exception:
                pass
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        if method != "HEAD" and resp_body:
            try:
                self.wfile.write(resp_body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_GET(self): self._forward()
    def do_POST(self): self._forward()
    def do_PUT(self): self._forward()
    def do_PATCH(self): self._forward()
    def do_DELETE(self): self._forward()
    def do_OPTIONS(self): self._forward()
    def do_HEAD(self): self._forward()


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"[juice-proxy] listening on {HOST}:{PORT} -> {UPSTREAM}", flush=True)
    print(f"[juice-proxy] logging to {LOG_PATH}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
