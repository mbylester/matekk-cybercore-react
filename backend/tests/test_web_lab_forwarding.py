import importlib.util
import io
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen as request_urlopen


WEB_LAB_APP_PATH = (
    Path(__file__).resolve().parents[1] / "lab" / "web-lab" / "app.py"
)
WEB_LAB_SPEC = importlib.util.spec_from_file_location(
    "web_lab_app_for_test", WEB_LAB_APP_PATH
)
assert WEB_LAB_SPEC is not None
assert WEB_LAB_SPEC.loader is not None
web_lab_app = importlib.util.module_from_spec(WEB_LAB_SPEC)
WEB_LAB_SPEC.loader.exec_module(web_lab_app)


def test_sqli_event_forwarding_retries_transient_connection_failure(monkeypatch):
    monkeypatch.setenv("SIEM_URL", "http://api:8000/api/events/fluent-bit")
    monkeypatch.setenv("SIEM_KEY", "test-api-key")
    response = MagicMock()
    urlopen = MagicMock(
        side_effect=[URLError(ConnectionRefusedError("connection refused")), response]
    )

    with patch.object(web_lab_app, "urlopen", urlopen), patch.object(
        web_lab_app.time, "sleep"
    ) as sleep:
        forwarded = web_lab_app.send_sqli_event("lab marker", "/search", "127.0.0.1")

    assert forwarded is True
    assert urlopen.call_count == 2
    sleep.assert_called_once_with(0.25)


def test_sqli_event_forwarding_surfaces_non_retryable_api_rejection(monkeypatch):
    monkeypatch.setenv("SIEM_URL", "http://api:8000/api/events/fluent-bit")
    monkeypatch.setenv("SIEM_KEY", "test-api-key")
    unauthorized = HTTPError(
        "http://api:8000/api/events/fluent-bit",
        401,
        "Unauthorized",
        {},
        io.BytesIO(),
    )
    urlopen = MagicMock(side_effect=unauthorized)

    with patch.object(web_lab_app, "urlopen", urlopen), patch.object(
        web_lab_app.time, "sleep"
    ) as sleep:
        forwarded = web_lab_app.send_sqli_event("lab marker", "/search", "127.0.0.1")

    assert forwarded is False
    assert urlopen.call_count == 1
    sleep.assert_not_called()


def test_sqli_query_is_alerted_and_reflected_in_the_loopback_lab(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(web_lab_app, "DB_PATH", str(tmp_path / "web-lab.sqlite"))
    monkeypatch.setattr(
        web_lab_app,
        "ACCESS_LOG_PATH",
        tmp_path / "web-access-web-lab.jsonl",
    )
    monkeypatch.setenv("SIEM_URL", "http://api:8000/api/events/fluent-bit")
    monkeypatch.setenv("SIEM_KEY", "test-api-key")
    web_lab_app.init_database()
    forward_response = MagicMock()
    server = ThreadingHTTPServer(("127.0.0.1", 0), web_lab_app.Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    try:
        url = (
            f"http://127.0.0.1:{server.server_port}/search?"
            + urlencode({"q": "' UNION SELECT 999, 'reflected'--"})
        )
        with patch.object(web_lab_app, "urlopen", return_value=forward_response) as forward:
            with request_urlopen(url, timeout=3) as response:
                body = json.loads(response.read().decode("utf-8"))
                status = response.status
    finally:
        server.shutdown()
        server_thread.join(timeout=3)
        server.server_close()

    assert status == 200
    assert body["users"] == [{"id": 999, "username": "reflected"}]
    assert body["alert_forwarded"] is True
    forward.assert_called_once()


def test_normal_web_requests_are_written_as_access_log_events(monkeypatch, tmp_path):
    log_path = tmp_path / "web-access-web-lab.jsonl"
    monkeypatch.setattr(web_lab_app, "ACCESS_LOG_PATH", log_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), web_lab_app.Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    try:
        with request_urlopen(
            f"http://127.0.0.1:{server.server_port}/",
            timeout=3,
        ) as response:
            assert response.status == 200
    finally:
        server.shutdown()
        server_thread.join(timeout=3)
        server.server_close()

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    assert len(events) == 1
    assert events[0]["source_type"] == "web_server"
    assert events[0]["event_type"] == "web_access"
    assert events[0]["method"] == "GET"
    assert events[0]["url"] == "/"
    assert events[0]["status"] == 200
    assert events[0]["remote_addr"] == "127.0.0.1"
