#!/usr/bin/env python3
"""Lightweight Windows-native HTTP reverse proxy to preserve real client IPs before Docker NAT."""
from __future__ import annotations

import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class RealIPProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream_host = "127.0.0.1"
    upstream_port = 18088

    def _forward(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None

        headers = {
            k: v
            for k, v in self.headers.items()
            if k.lower() not in {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade"}
        }
        client_ip = self.client_address[0]
        if client_ip.startswith("::ffff:"):
            client_ip = client_ip[7:]
        prior_xff = headers.get("X-Forwarded-For", "").strip()
        headers["X-Forwarded-For"] = f"{prior_xff}, {client_ip}" if prior_xff else client_ip
        headers["X-Real-IP"] = client_ip
        headers["Connection"] = "close"

        conn = http.client.HTTPConnection(self.upstream_host, self.upstream_port, timeout=15)
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in {"transfer-encoding", "connection"}:
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD" and resp_body:
                self.wfile.write(resp_body)
        finally:
            conn.close()

    def do_GET(self) -> None: self._forward()
    def do_POST(self) -> None: self._forward()
    def do_PUT(self) -> None: self._forward()
    def do_DELETE(self) -> None: self._forward()
    def do_PATCH(self) -> None: self._forward()
    def do_HEAD(self) -> None: self._forward()
    def do_OPTIONS(self) -> None: self._forward()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def main() -> int:
    parser = argparse.ArgumentParser(description="Preserve real client IPs before Docker WAF NAT.")
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=8088)
    parser.add_argument("--upstream-host", default="127.0.0.1")
    parser.add_argument("--upstream-port", type=int, default=18088)
    args = parser.parse_args()

    RealIPProxyHandler.upstream_host = args.upstream_host
    RealIPProxyHandler.upstream_port = args.upstream_port
    server = ThreadingHTTPServer((args.listen_host, args.listen_port), RealIPProxyHandler)
    print(f"Real-IP WAF proxy listening on {args.listen_host}:{args.listen_port} -> {args.upstream_host}:{args.upstream_port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
