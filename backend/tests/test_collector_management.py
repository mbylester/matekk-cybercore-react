import json
import os
from pathlib import Path
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import oidc
from app.main import app
from app.models.database_models import Base
from app.repositories import database
from app.services import collector_management

client = TestClient(app)
# Captured at import, before any test can restart the collector.
INITIAL_LAST_RESTART_AT = collector_management._last_restart_at


def isolated_database(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    return engine


@pytest.fixture
def configured_collector(monkeypatch, tmp_path):
    repository = tmp_path / "repo"
    collector_dir = repository / "collector"
    data_dir = collector_dir / "data"
    data_dir.mkdir(parents=True)
    config_path = collector_dir / "fluent-bit.yaml"
    inputs_path = collector_dir / "fluent-bit-managed-windows.yaml"
    state_path = collector_dir / "collector-inputs-windows.json"
    config_path.write_text(
        "includes:\n"
        "  - fluent-bit-managed-windows.yaml\n"
        "parsers:\n"
        "  - name: json\n"
        "    format: json\n",
        encoding="utf-8",
    )
    initial_inputs = {
        "pipeline": {
            "inputs": [{
                "name": "tail",
                "tag": "events.test",
                "path": str(data_dir / "*.jsonl"),
                "parser": "json",
                "db": "events-test.sqlite",
            }]
        }
    }
    from ruamel.yaml import YAML

    with inputs_path.open("w", encoding="utf-8") as handle:
        YAML().dump(initial_inputs, handle)
    state_path.write_text(
        json.dumps({"inputs": None, "pending_restart": False}),
        encoding="utf-8",
    )
    settings = collector_management.CollectorSettings(
        profile="windows",
        repository_root=repository,
        config_path=config_path,
        inputs_path=inputs_path,
        state_path=state_path,
        metrics_url="http://fluent-bit.test/api/v1/metrics",
        reload_url="",
        restart_script=collector_dir / "Restart-FluentBit.ps1",
    )
    monkeypatch.setattr(collector_management, "SETTINGS", settings)
    monkeypatch.setattr(collector_management, "_last_restart_at", INITIAL_LAST_RESTART_AT)
    collector_management._input_record_observations.clear()
    monkeypatch.setenv("FLUENT_BIT_PATH", "")
    return settings


def set_identity(monkeypatch, roles):
    claims = {
        "sub": "test-user",
        "preferred_username": "test-user",
        "realm_access": {"roles": roles},
    }
    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: claims)
    return claims


def test_managed_input_profiles_preserve_configured_sources():
    repository = Path(__file__).resolve().parents[2]
    collector_dir = repository / "collector"
    from ruamel.yaml import YAML

    parser = YAML(typ="safe")
    cases = [
        (
            "fluent-bit.yaml",
            "fluent-bit-managed-windows.yaml",
            {
                "windows.security",
                "windows.powershell",
                "windows.system",
                "events.fim",
                "events.process",
                "events.suricata_dns",
                "events.web_server",
                "events.email",
                "events.m365",
                "events.firewall",
            },
        ),
        (
            "fluent-bit-linux-docker.yaml",
            "managed-linux/fluent-bit-managed-linux.yaml",
            {"linux.auth", "linux.firewall", "linux.auditd", "events.suricata_dns"},
        ),
    ]
    for config_name, managed_name, expected_tags in cases:
        config = parser.load((collector_dir / config_name).read_text(encoding="utf-8"))
        assert managed_name in config["includes"]
        managed = parser.load(
            (collector_dir / managed_name).read_text(encoding="utf-8")
        )
        tags = {item["tag"] for item in managed["pipeline"]["inputs"]}
        assert expected_tags <= tags


class MetricsResponse:
    status_code = 200

    def raise_for_status(self):
        return None

    def json(self):
        return {
            "input": {"tail.0": {"records": 8, "bytes": 640, "errors": 0}},
            "output": {"http.0": {"proc_records": 7, "proc_bytes": 512, "retries": 1}},
            "filter": {"grep.0": {"drop_records": 2}},
            "uptime_sec": 420,
        }


class ReloadResponse:
    status_code = 200

    def raise_for_status(self):
        return None

    def json(self):
        return {"reload": "done", "status": 0}

    @property
    def text(self):
        return '{"reload":"done","status":0}'


@contextmanager
def mock_fluent_bit(state):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/api/v1/metrics":
                self.send_error(404)
                return
            delay = state.get("metrics_delay", 0)
            if delay:
                time.sleep(delay)
            body = state.get("metrics_body")
            if body is None:
                body = json.dumps(state.get("metrics", {
                    "input": {"tail.0": {"records": 8, "bytes": 640, "errors": 0}},
                    "output": {"http.0": {"proc_records": 7, "proc_bytes": 512, "retries": 1}},
                    "filter": {"grep.0": {"drop_records": 2}},
                    "uptime_sec": 420,
                })).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def do_POST(self):
            if self.path != "/api/v2/reload":
                self.send_error(404)
                return
            content_length = int(self.headers.get("Content-Length", "0"))
            state.setdefault("reload_requests", []).append(self.rfile.read(content_length))
            status = state.get("reload_status", 200)
            body = state.get("reload_body")
            if body is None:
                body = b'{"reload":"done","status":0}'
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def set_fluent_bit_urls(monkeypatch, settings, base_url):
    monkeypatch.setattr(
        collector_management,
        "SETTINGS",
        replace(
            settings,
            metrics_url=f"{base_url}/api/v1/metrics",
            reload_url=f"{base_url}/api/v2/reload",
        ),
    )


def write_fluent_bit_stub(directory: Path, exit_code: int, stderr: str = "") -> Path:
    if os.name == "nt":
        path = directory / "fluent-bit-stub.cmd"
        script = "@echo off\r\n"
        if stderr:
            script += f"echo {stderr} 1>&2\r\n"
        script += f"exit /b {exit_code}\r\n"
        path.write_text(script, encoding="utf-8")
    else:
        path = directory / "fluent-bit-stub"
        script = "#!/bin/sh\n"
        if stderr:
            script += f"echo '{stderr}' >&2\n"
        script += f"exit {exit_code}\n"
        path.write_text(script, encoding="utf-8")
        path.chmod(0o755)
    return path


def test_collector_read_is_available_to_analysts_and_normalizes_metrics(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["analyst"])
    monkeypatch.setattr(collector_management.httpx, "get", lambda *_args, **_kwargs: MetricsResponse())

    inputs = client.get("/api/collector/inputs")
    metrics = client.get("/api/collector/metrics")

    assert inputs.status_code == 200
    assert inputs.json()["inputs"][0]["id"] == "events.test"
    assert inputs.json()["inputs"][0]["records"] == 8
    assert metrics.status_code == 200
    assert metrics.json()["inputRecords"] == 8
    assert metrics.json()["outputRecords"] == 7
    assert metrics.json()["retries"] == 1
    assert metrics.json()["droppedRecords"] == 2


def test_metrics_proxy_uses_local_fluent_bit_http_server(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["analyst"])
    state = {}
    with mock_fluent_bit(state) as base_url:
        set_fluent_bit_urls(monkeypatch, configured_collector, base_url)

        response = client.get("/api/collector/metrics")

    assert response.status_code == 200
    assert response.json()["inputRecords"] == 8
    assert response.json()["inputBytes"] == 640
    assert response.json()["outputRecords"] == 7
    assert response.json()["retries"] == 1
    assert response.json()["droppedRecords"] == 2
    assert response.json()["uptimeSeconds"] == 420


def test_metrics_proxy_rejects_malformed_json(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["analyst"])
    with mock_fluent_bit({"metrics_body": b"{not-json"}) as base_url:
        set_fluent_bit_urls(monkeypatch, configured_collector, base_url)
        response = client.get("/api/collector/metrics")

    assert response.status_code == 503
    assert response.json()["code"] == "collector_unreachable"


def test_metrics_proxy_maps_timeout_to_unreachable(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["analyst"])
    with mock_fluent_bit({"metrics_delay": 3.0}) as base_url:
        set_fluent_bit_urls(monkeypatch, configured_collector, base_url)
        response = client.get("/api/collector/metrics")

    assert response.status_code == 503
    assert response.json()["code"] == "collector_unreachable"


def test_metrics_proxy_maps_connection_refused_to_unreachable(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["analyst"])
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    monkeypatch.setattr(
        collector_management,
        "SETTINGS",
        replace(configured_collector, metrics_url=f"http://127.0.0.1:{port}/api/v1/metrics"),
    )

    response = client.get("/api/collector/metrics")

    assert response.status_code == 503
    assert response.json()["code"] == "collector_unreachable"


def test_collector_writes_require_admin_and_denial_is_audited(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["analyst"])

    response = client.put(
        "/api/collector/inputs/events.test/toggle",
        json={"enabled": False},
    )

    assert response.status_code == 403
    audit = database.get_audit_history("collector", "/api/collector/inputs/events.test/toggle")
    assert audit[0]["action"] == "collector_write_denied"
    assert audit[0]["details"]["outcome"] == "failed"


def test_toggle_persists_disabled_input_and_audit(monkeypatch, configured_collector):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])

    response = client.put(
        "/api/collector/inputs/events.test/toggle",
        json={"enabled": False},
    )

    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert response.json()["applied"] is True
    assert response.json()["error"] is None
    assert response.json()["restartRequired"] is True
    saved = json.loads(configured_collector.state_path.read_text(encoding="utf-8"))
    assert saved["inputs"][0]["enabled"] is False
    assert saved["pending_restart"] is True
    assert "inputs: []" in configured_collector.inputs_path.read_text(encoding="utf-8")
    audit = database.get_audit_history("collector", "events.test")
    assert audit[0]["action"] == "collector_input_toggled"
    assert audit[0]["details"]["outcome"] == "success"


def test_add_input_persists_allowlisted_tail_config_and_audit(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])

    response = client.post(
        "/api/collector/inputs",
        json={
            "type": "tail",
            "path": str(configured_collector.repository_root / "collector" / "data" / "new.jsonl"),
            "parser": "json",
            "tag": "events.added",
        },
    )

    assert response.status_code == 200
    assert response.json()["applied"] is True
    assert response.json()["input"]["id"] == "events.added"
    saved = json.loads(configured_collector.state_path.read_text(encoding="utf-8"))
    assert [item["tag"] for item in saved["inputs"]] == ["events.test", "events.added"]
    assert saved["pending_restart"] is True
    managed = collector_management._load_yaml(configured_collector.inputs_path)
    generated_input = next(
        item for item in managed["pipeline"]["inputs"] if item["tag"] == "events.added"
    )
    assert generated_input["buffer_chunk_size"] == "64k"
    assert generated_input["buffer_max_size"] == "1M"
    assert generated_input["skip_long_lines"] == "on"
    assert generated_input["rotate_wait"] == 30
    assert generated_input["db.locking"] is True
    assert generated_input["mem_buf_limit"] == "50M"
    audit = database.get_audit_history("collector", "events.added")
    assert audit[0]["action"] == "collector_input_added"
    assert audit[0]["details"]["outcome"] == "success"


def test_add_input_persists_optional_source_type_filter(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    response = client.post(
        "/api/collector/inputs",
        json={
            "type": "tail",
            "path": str(configured_collector.repository_root / "collector" / "data" / "web.jsonl"),
            "parser": "json",
            "tag": "events.web",
            "source_type": "web_server",
        },
    )

    assert response.status_code == 200
    assert response.json()["input"]["sourceType"] == "web_server"
    managed = collector_management._load_yaml(configured_collector.inputs_path)
    assert managed["pipeline"]["filters"] == [
        {
            "name": "record_modifier",
            "match": "events.web",
            "record": ["source_type web_server"],
        }
    ]


def test_config_dry_run_accepts_generated_input_with_stub(
    monkeypatch, configured_collector, tmp_path
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    stub = write_fluent_bit_stub(tmp_path, 0)
    monkeypatch.setenv("FLUENT_BIT_PATH", str(stub))

    response = client.post(
        "/api/collector/inputs",
        json={
            "type": "tail",
            "path": str(configured_collector.repository_root / "collector" / "data" / "stub.jsonl"),
            "parser": "json",
            "tag": "events.stub",
        },
    )

    assert response.status_code == 200
    assert response.json()["applied"] is True
    assert json.loads(configured_collector.state_path.read_text(encoding="utf-8"))["inputs"][-1]["id"] == "events.stub"


def test_config_dry_run_failure_preserves_config_and_audits_stderr(
    monkeypatch, configured_collector, tmp_path
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    stub = write_fluent_bit_stub(tmp_path, 17, "stub rejected candidate syntax")
    monkeypatch.setenv("FLUENT_BIT_PATH", str(stub))
    before_yaml = configured_collector.inputs_path.read_bytes()
    before_state = configured_collector.state_path.read_bytes()

    response = client.post(
        "/api/collector/inputs",
        json={
            "type": "tail",
            "path": str(configured_collector.repository_root / "collector" / "data" / "stub.jsonl"),
            "parser": "json",
            "tag": "events.stub",
        },
    )

    assert response.status_code == 422
    assert response.json()["code"] == "collector_config_invalid"
    assert "stub rejected candidate syntax" in response.json()["error"]
    assert configured_collector.inputs_path.read_bytes() == before_yaml
    assert configured_collector.state_path.read_bytes() == before_state
    audit = database.get_audit_history("collector", "events.stub")
    assert audit[0]["action"] == "collector_input_added"
    assert audit[0]["details"]["outcome"] == "failed"


WINDOWS_TAIL_BASES = [
    r"C:\CyberCore\collector\data",
    r"C:\Windows\System32\LogFiles\Firewall",
]


def test_windows_tail_path_normalizes_drive_case_and_mixed_separators():
    validated = collector_management._validate_windows_tail_path(
        r"c:/CyberCore\collector/data\fim-*.jsonl",
        WINDOWS_TAIL_BASES,
    )

    assert validated == r"C:\CyberCore\collector\data\fim-*.jsonl"


def test_windows_tail_path_allows_configured_unc_base():
    validated = collector_management._validate_windows_tail_path(
        r"\\FILESERVEr\collector\data\events.jsonl",
        [r"\\fileserver\collector\data"],
    )

    assert validated == r"\\FILESERVEr\collector\data\events.jsonl"


@pytest.mark.parametrize(
    "path",
    [
        r"C:\CyberCore\collector\data\..\Windows\System32\events.log",
        r"C:/CyberCore\collector/data/../Windows/System32/events.log",
        r"C:\CyberCore\collector\data\events.log:stream",
        r"C:\CyberCore\collector\data\events.jsonl.",
        "C:\\CyberCore\\collector\\data \\events.jsonl",
        "C:\\CyberCore\\collector\\data\\events.jsonl ",
        r"C:\CyberCore\collector\data\MATEKK~1\events.jsonl",
        r"C:\CyberCore\collector\data\CON",
        r"C:\CyberCore\collector\data\NUL.txt",
        r"C:\CyberCore\collector\data\COM1.log",
        r"C:\CyberCore\collector\data\LPT9.txt",
        r"\\?\C:\CyberCore\collector\data\events.jsonl",
        r"\\.\C:\CyberCore\collector\data\events.jsonl",
        r"\\outside\share\logs\events.jsonl",
        r"collector\data\events.jsonl",
    ],
)
def test_windows_tail_path_rejects_ambiguous_or_unallowlisted_paths(path):
    with pytest.raises(collector_management.CollectorManagementError) as error:
        collector_management._validate_windows_tail_path(path, WINDOWS_TAIL_BASES)

    assert error.value.status_code == 422
    assert error.value.code == "invalid_input"


@pytest.mark.parametrize(
    "body",
    [
        {"type": "exec", "tag": "events.bad"},
        {"type": "tail", "path": r"C:\outside\..\secret.log", "parser": "json", "tag": "events.bad"},
        {"type": "winevtlog", "channel": "Microsoft-Evil/Operational", "tag": "events.bad"},
        {"type": "tail", "path": r"C:\repo\collector\data\file.jsonl", "parser": "powershell", "tag": "events.bad"},
        {"type": "tail", "path": r"C:\repo\collector\data\file.jsonl", "parser": "json", "tag": "events.bad", "source_type": "powershell"},
    ],
)
def test_add_rejects_unallowlisted_input_values(
    monkeypatch, configured_collector, body
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    before_yaml = configured_collector.inputs_path.read_bytes()
    before_state = configured_collector.state_path.read_bytes()

    response = client.post("/api/collector/inputs", json=body)

    assert response.status_code == 422
    assert response.json()["ok"] is False
    assert configured_collector.inputs_path.read_bytes() == before_yaml
    assert configured_collector.state_path.read_bytes() == before_state
    audit = database.get_audit_history("collector")
    assert audit[0]["action"] == "collector_input_added"
    assert audit[0]["details"]["outcome"] == "failed"


def test_invalid_generated_config_does_not_change_persisted_files(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    before_yaml = configured_collector.inputs_path.read_bytes()
    before_state = configured_collector.state_path.read_bytes()

    def reject_candidate(*_args):
        raise collector_management.CollectorManagementError(
            422, "collector_config_invalid", "test validation failure"
        )

    monkeypatch.setattr(collector_management, "_validate_candidate", reject_candidate)
    response = client.put(
        "/api/collector/inputs/events.test/toggle",
        json={"enabled": False},
    )

    assert response.status_code == 422
    assert response.json()["code"] == "collector_config_invalid"
    assert configured_collector.inputs_path.read_bytes() == before_yaml
    assert configured_collector.state_path.read_bytes() == before_state


def test_restart_rejects_concurrent_requests(monkeypatch, configured_collector):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    assert collector_management.RESTART_LOCK.acquire(blocking=False)
    try:
        response = client.post("/api/collector/restart", json={})
    finally:
        collector_management.RESTART_LOCK.release()

    assert response.status_code == 409
    assert response.json()["code"] == "collector_restart_in_progress"
    audit = database.get_audit_history("collector", "fluent-bit")
    assert audit[0]["details"]["outcome"] == "failed"


def test_restart_reloads_and_records_audit(monkeypatch, configured_collector):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    configured_collector = collector_management.CollectorSettings(
        **{
            **configured_collector.__dict__,
            "reload_url": "http://fluent-bit.test/api/v2/reload",
        }
    )
    monkeypatch.setattr(collector_management, "SETTINGS", configured_collector)
    monkeypatch.setattr(
        collector_management.httpx,
        "post",
        lambda *_args, **_kwargs: ReloadResponse(),
    )

    response = client.post("/api/collector/restart", json={})

    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert response.json()["status"] == "reloaded"
    audit = database.get_audit_history("collector", "fluent-bit")
    assert audit[0]["action"] == "collector_restarted"
    assert audit[0]["details"]["outcome"] == "success"


def test_restart_works_in_the_first_minute_after_boot(monkeypatch, configured_collector):
    configured_collector = collector_management.CollectorSettings(
        **{
            **configured_collector.__dict__,
            "reload_url": "http://fluent-bit.test/api/v2/reload",
        }
    )
    monkeypatch.setattr(collector_management, "SETTINGS", configured_collector)
    monkeypatch.setattr(collector_management.time, "monotonic", lambda: 5.0)
    monkeypatch.setattr(
        collector_management.httpx, "post", lambda *_args, **_kwargs: ReloadResponse()
    )

    assert collector_management.restart_collector()["status"] == "reloaded"


@pytest.mark.parametrize(
    ("reload_status", "reload_body", "expected_status", "expected_code"),
    [
        (200, None, 200, None),
        (200, b'{"reload":"in progress","status":-2}', 422, "collector_config_invalid"),
        (503, b"", 503, "collector_unreachable"),
        (400, b"invalid Fluent Bit config", 422, "collector_config_invalid"),
    ],
)
def test_reload_http_outcomes_are_reported_and_audited(
    monkeypatch, configured_collector, reload_status, reload_body, expected_status, expected_code
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    state = {
        "reload_status": reload_status,
        "reload_body": reload_body,
    }
    before_yaml = configured_collector.inputs_path.read_bytes()
    before_state = configured_collector.state_path.read_bytes()
    with mock_fluent_bit(state) as base_url:
        set_fluent_bit_urls(monkeypatch, configured_collector, base_url)
        toggle = client.put(
            "/api/collector/inputs/events.test/toggle",
            json={"enabled": False},
        )
        assert toggle.status_code == 200
        pending_yaml = configured_collector.inputs_path.read_bytes()
        pending_state = configured_collector.state_path.read_bytes()

        response = client.post("/api/collector/restart", json={})

    assert response.status_code == expected_status
    audit = database.get_audit_history("collector", "fluent-bit")
    assert audit[0]["action"] == "collector_restarted"
    if expected_code is None:
        assert response.json()["status"] == "reloaded"
        assert json.loads(configured_collector.state_path.read_text(encoding="utf-8"))["pending_restart"] is False
        assert audit[0]["details"]["outcome"] == "success"
    else:
        assert response.json()["code"] == expected_code
        assert audit[0]["details"]["outcome"] == "failed"
        if reload_status == 503:
            assert configured_collector.inputs_path.read_bytes() == pending_yaml
            assert configured_collector.state_path.read_bytes() == pending_state
        else:
            assert reload_body.decode() in response.json()["error"]
            assert configured_collector.inputs_path.read_bytes() == before_yaml
            assert configured_collector.state_path.read_bytes() == before_state
            assert len(state["reload_requests"]) == 2


def test_restart_rejects_invalid_managed_yaml_and_restores_backup(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    before_yaml = configured_collector.inputs_path.read_bytes()
    before_state = configured_collector.state_path.read_bytes()
    state = {}

    with mock_fluent_bit(state) as base_url:
        set_fluent_bit_urls(monkeypatch, configured_collector, base_url)
        toggle = client.put(
            "/api/collector/inputs/events.test/toggle",
            json={"enabled": False},
        )
        assert toggle.status_code == 200
        configured_collector.inputs_path.write_text(
            "pipeline:\n  inputs: [",
            encoding="utf-8",
        )

        response = client.post("/api/collector/restart", json={})

    assert response.status_code == 422
    assert response.json()["code"] == "collector_config_invalid"
    assert "not valid YAML" in response.json()["error"]
    assert configured_collector.inputs_path.read_bytes() == before_yaml
    assert configured_collector.state_path.read_bytes() == before_state
    assert len(state["reload_requests"]) == 1
    audit = database.get_audit_history("collector", "fluent-bit")
    assert audit[0]["action"] == "collector_restarted"
    assert audit[0]["details"]["outcome"] == "failed"


def test_successful_restart_resets_per_input_counter_observation(
    monkeypatch, configured_collector
):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["admin"])
    state = {
        "metrics": {
            "input": {"tail.0": {"records": 10, "bytes": 640, "errors": 0}},
            "output": {},
            "uptime_sec": 420,
        }
    }
    with mock_fluent_bit(state) as base_url:
        set_fluent_bit_urls(monkeypatch, configured_collector, base_url)
        initial = client.get("/api/collector/inputs")
        previous_record_time = initial.json()["inputs"][0]["lastRecordTime"]
        restarted = client.post("/api/collector/restart", json={})

        state["metrics"]["input"]["tail.0"]["records"] = 0
        reset = client.get("/api/collector/inputs")
        state["metrics"]["input"]["tail.0"]["records"] = 3
        resumed = client.get("/api/collector/inputs")

    assert initial.status_code == 200
    assert previous_record_time
    assert restarted.status_code == 200
    assert reset.json()["inputs"][0]["records"] == 0
    assert reset.json()["inputs"][0]["lastRecordTime"] is None
    assert resumed.json()["inputs"][0]["records"] == 3
    assert resumed.json()["inputs"][0]["lastRecordTime"]
    assert resumed.json()["inputs"][0]["lastRecordTime"] >= previous_record_time


def test_metrics_unreachable_returns_clear_503(monkeypatch, configured_collector):
    isolated_database(monkeypatch)
    set_identity(monkeypatch, ["analyst"])

    def unreachable(*_args, **_kwargs):
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(collector_management.httpx, "get", unreachable)
    response = client.get("/api/collector/metrics")

    assert response.status_code == 503
    assert response.json()["code"] == "collector_unreachable"
