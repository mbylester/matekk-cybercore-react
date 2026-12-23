import importlib.util
import json
from pathlib import Path
import sys

import pytest

from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.services.collector_profile import load_collector_config

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_ROOT = ROOT / "collector"
if str(COLLECTOR_ROOT) not in sys.path:
    sys.path.insert(0, str(COLLECTOR_ROOT))


def _load_collector_module(name: str):
    path = ROOT / "collector" / name
    spec = importlib.util.spec_from_file_location(f"collector_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _batch_event(record: dict):
    normalized = normalize_event(record, hostname="sensor-01")
    return Batch(
        agent_id="contract-test",
        hostname="sensor-01",
        events=[normalized],
    ).events[0]


COLLECTOR_PROFILES = (
    "fluent-bit.yaml",
    "fluent-bit-windows-lab.yaml",
    "fluent-bit-linux.yaml",
    "fluent-bit-linux-docker.yaml",
    "fluent-bit-ndr.yaml",
    "fluent-bit-windows-etw.yaml",
)


@pytest.mark.parametrize(
    "filename",
    COLLECTOR_PROFILES,
)
def test_collector_profiles_resolve_shared_delivery_outputs(filename):
    config = load_collector_config(ROOT / "collector" / filename)

    assert "includes" not in config
    outputs = config["pipeline"]["outputs"]
    # Graylog GELF dual-shipping is disabled in collector/fluent-bit-delivery.yaml
    # for now, so CyberCore HTTP is the only delivery output.
    assert {output["name"] for output in outputs} == {"http"}
    output = next(item for item in outputs if item["name"] == "http")
    assert output["uri"] == "/api/events/fluent-bit"
    assert output["port"] == "${SIEM_PORT}"
    assert output["retry_limit"] is False
    assert output["tls"] == "${SIEM_TLS}"
    assert output["tls.verify"] == "${SIEM_TLS_VERIFY}"
    assert output["tls.ca_file"] == "${SIEM_CA_CERT}"
    assert output["tls.crt_file"] == "${SIEM_CLIENT_CERT}"
    assert output["tls.key_file"] == "${SIEM_CLIENT_KEY}"
    assert "X-Agent-Key ${AGENT_KEY}" in output["header"]
    assert "agent-id ${AGENT_ID}" in output["header"]
    assert "hostname ${AGENT_HOSTNAME}" in output["header"]


def test_agent_env_template_and_state_paths_are_per_agent():
    template = (COLLECTOR_ROOT / "agent.env.example").read_text(encoding="utf-8")
    for name in ("SIEM_HOST", "SIEM_PORT", "SIEM_CA_CERT", "SIEM_CLIENT_CERT", "SIEM_CLIENT_KEY", "AGENT_ID", "AGENT_KEY", "AGENT_HOSTNAME", "AGENT_STORAGE_DIR"):
        assert f"{name}=" in template

    for filename in ("fluent-bit.yaml", "fluent-bit-linux.yaml"):
        config = load_collector_config(COLLECTOR_ROOT / filename)
        assert config["service"]["storage.path"] == "${AGENT_STORAGE_DIR}/storage"
        for item in config["pipeline"]["inputs"]:
            if item.get("name") in {"tail", "systemd", "winevtlog"} and "db" in item:
                assert item["db"].startswith("${AGENT_STORAGE_DIR}/")


@pytest.mark.parametrize("filename", COLLECTOR_PROFILES)
def test_collector_filters_use_plugin_specific_properties(filename):
    config = load_collector_config(ROOT / "collector" / filename)

    for item in config["pipeline"]["filters"]:
        if item.get("name") == "grep":
            assert set(item) <= {"name", "match", "regex", "exclude", "logical_op"}
        if "record" in item:
            assert item.get("name") in {"record_modifier", "modify"}


def test_windows_profiles_share_event_filter_policy():
    base = load_collector_config(ROOT / "collector" / "fluent-bit.yaml")
    lab = load_collector_config(ROOT / "collector" / "fluent-bit-windows-lab.yaml")

    for tag in ("windows.security", "windows.powershell", "windows.system"):
        base_filter = next(
            item for item in base["pipeline"]["filters"]
            if item.get("name") == "grep" and item.get("match") == tag
        )
        lab_filter = next(
            item for item in lab["pipeline"]["filters"]
            if item.get("name") == "grep" and item.get("match") == tag
        )
        assert base_filter == lab_filter


def test_normalizes_event_id_and_channel_from_nested_fields():
    event = _batch_event(
        {
            "source": "log",
            "platform": "windows",
            "fields": {"EventID": "4625", "Channel": "Security"},
            "log": "An account failed to log on",
        }
    )

    assert str(event.event_id) == "4625"
    assert event.channel == "Security"
    assert event.fields["EventID"] == "4625"
    assert event.fields["Channel"] == "Security"


def test_windows_firewall_events_match_cross_platform_scan_rules():
    config = load_collector_config(ROOT / "collector" / "fluent-bit.yaml")
    firewall_modifiers = [
        item for item in config["pipeline"]["filters"]
        if item.get("name") == "record_modifier"
        and item.get("match") == "events.firewall"
    ]

    assert any("platform generic" in item.get("record", []) for item in firewall_modifiers)


def test_suricata_alert_from_lua_filter_is_accepted_and_normalized():
    event = _batch_event(
        {
            "timestamp": "2026-11-01T10:00:00Z",
            "source": "log",
            "source_type": "suricata_alert",
            "message": "Nmap SYN scan",
            "EventData": {
                "SourceIp": "192.0.2.10",
                "DestinationIp": "198.51.100.20",
                "SourcePort": "51000",
                "DestinationPort": "443",
                "Protocol": "TCP",
                "AlertSignature": "Nmap SYN scan",
                "AlertCategory": "Scan",
                "EventType": "alert",
            },
        }
    )

    assert event.source_type == "suricata_alert"
    assert event.src_ip == "192.0.2.10"
    assert event.dst_ip == "198.51.100.20"
    assert event.dst_port == 443
    assert event.alert_signature == "Nmap SYN scan"
    assert event.parser_name == "suricata_eve"


def test_raw_suricata_eve_alert_is_accepted():
    event = _batch_event(
        {
            "timestamp": "2026-11-01T10:00:00Z",
            "event_type": "alert",
            "src_ip": "192.0.2.11",
            "dest_ip": "198.51.100.21",
            "src_port": 51001,
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "signature": "ET SCAN Nmap",
                "category": "Attempted Recon",
                "severity": 2,
                "signature_id": 2001,
            },
        }
    )

    assert event.source_type == "suricata_alert"
    assert event.src_ip == "192.0.2.11"
    assert event.dst_port == 80
    assert event.alert_signature == "ET SCAN Nmap"
    assert event.alert_category == "Attempted Recon"


def test_suricata_dns_response_is_retained_but_not_alert_eligible():
    event = _batch_event(
        {
            "timestamp": "2026-11-01T10:00:00Z",
            "source": "log",
            "source_type": "dns",
            "src_ip": "192.0.2.53",
            "dest_ip": "192.0.2.10",
            "dns": {
                "version": 3,
                "type": "response",
                "queries": [{"rrname": "update.example.org", "rrtype": "A"}],
            },
            "EventData": {
                "SourceIp": "192.0.2.53",
                "DNSQuery": "update.example.org",
            },
        }
    )

    assert event.source_type == "dns"
    assert event.src_ip == "192.0.2.53"
    assert event.fields["DNSQuery"] == "update.example.org"
    assert event.alert_eligible is False


def test_suricata_dns_request_remains_alert_eligible():
    event = _batch_event(
        {
            "timestamp": "2026-11-01T10:00:00Z",
            "source": "log",
            "source_type": "dns",
            "src_ip": "192.0.2.10",
            "dest_ip": "192.0.2.53",
            "dns": {
                "version": 3,
                "type": "request",
                "queries": [{"rrname": "update.example.org", "rrtype": "A"}],
            },
            "EventData": {
                "SourceIp": "192.0.2.10",
                "DNSQuery": "update.example.org",
            },
        }
    )

    assert event.source_type == "dns"
    assert event.src_ip == "192.0.2.10"
    assert event.alert_eligible is True


def test_raw_zeek_json_is_accepted_with_network_fields():
    event = _batch_event(
        {
            "ts": 1793514400.0,
            "source": "log",
            "source_type": "zeek",
            "service": "ssl",
            "id.orig_h": "192.0.2.12",
            "id.resp_h": "198.51.100.22",
            "id.orig_p": 51002,
            "id.resp_p": 443,
            "proto": "tcp",
            "server_name": "suspicious.example",
            "ja3": "a0e9f5d64349fb13191bc781f81f42e1",
            "validation_status": "self signed certificate",
        }
    )

    assert event.source_type == "zeek"
    assert event.src_ip == "192.0.2.12"
    assert event.dst_ip == "198.51.100.22"
    assert event.dst_port == 443
    assert event.server_name == "suspicious.example"
    assert event.ja3 == "a0e9f5d64349fb13191bc781f81f42e1"
    assert event.parser_name == "zeek_json"
    assert event.log.startswith("zeek ssl raw=")


@pytest.mark.parametrize(
    ("filename", "function", "expected"),
    [
        ("watch_yara.py", "_to_cybercore_event", "yara"),
        ("poll_aws_cloudtrail.py", "_to_cybercore_event", "aws_cloudtrail"),
        ("poll_m365_audit.py", "_to_cybercore_event", "m365_audit"),
    ],
)
def test_standalone_collectors_declare_accurate_source_types(filename, function, expected):
    module = _load_collector_module(filename)
    factory = getattr(module, function)
    if filename == "watch_yara.py":
        record = factory("CyberCore_Test", r"C:\Temp\sample.bin", "abc")
    else:
        record = factory(module.SAMPLE_EVENTS[0])

    event = _batch_event(record)
    assert event.source_type == expected


def test_ndr_profile_parses_json_and_declares_distinct_sources():
    config = load_collector_config(ROOT / "collector" / "fluent-bit-ndr.yaml")
    inputs = {item["tag"]: item for item in config["pipeline"]["inputs"]}
    assert all(item.get("parser") == "json" for item in inputs.values())
    assert inputs["ndr.zeek.dns"]["path"].endswith("dns.json.log")
    assert inputs["ndr.zeek.net"]["path"].startswith("/logs/zeek/conn.json.log")

    modifiers = {
        item["match"]: item["record"]
        for item in config["pipeline"]["filters"]
        if item.get("name") == "record_modifier" and "record" in item
    }
    assert "source_type zeek" in modifiers["ndr.zeek.dns"]
    assert "source_type zeek" in modifiers["ndr.zeek.net"]
    assert "source_type suricata" in modifiers["ndr.suricata"]


def test_normalized_suricata_event_survives_queue_round_trip():
    first = normalize_event(
        {
            "timestamp": "2026-11-01T10:00:00Z",
            "event_type": "alert",
            "src_ip": "192.0.2.13",
            "dest_ip": "198.51.100.23",
            "alert": {"signature": "Contract round trip"},
        }
    )
    event = Batch(
        agent_id="contract-test",
        hostname="sensor-01",
        events=[first],
    ).events[0]
    second = normalize_event(event.model_dump(mode="json"), hostname="sensor-01")

    assert second["source_type"] == "suricata_alert"
    assert second["src_ip"] == "192.0.2.13"
    assert second["dst_ip"] == "198.51.100.23"
    assert second["alert_signature"] == "Contract round trip"


def test_collector_state_writes_are_atomic_and_validated(tmp_path):
    state_store = _load_collector_module("state_store.py")
    path = tmp_path / "nested" / "collector.json"

    state_store.save_state(path, {"last_key": "object-2"})
    assert state_store.load_state(path) == {"last_key": "object-2"}
    assert list(path.parent.glob("*.tmp")) == []

    path.write_text("not json", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Unable to load collector state"):
        state_store.load_state(path)


def test_cloudtrail_checkpoint_advances_only_after_successful_delivery(tmp_path, monkeypatch):
    module = _load_collector_module("poll_aws_cloudtrail.py")
    state_path = tmp_path / "cloudtrail.json"
    checkpoints = []
    delivered = []

    def fetch(bucket, prefix, max_objects, start_after=""):
        checkpoints.append(start_after)
        return [module.SAMPLE_EVENTS[0]], "AWSLogs/object-2.json.gz"

    def post(events, host, port, api_key):
        delivered.append(events)
        if len(delivered) == 1:
            raise OSError("delivery failed")

    monkeypatch.setenv("SIEM_KEY", "test-key")
    monkeypatch.setenv("AWS_CLOUDTRAIL_BUCKET", "test-bucket")
    monkeypatch.setattr(module, "_fetch_s3_cloudtrail", fetch)
    monkeypatch.setattr(module, "_post_to_cybercore", post)
    monkeypatch.setattr(sys, "argv", ["poll_aws_cloudtrail.py", "--state-file", str(state_path)])

    with pytest.raises(OSError, match="delivery failed"):
        module.main()
    assert not state_path.exists()

    module.main()
    assert state_path.exists()
    assert json.loads(state_path.read_text(encoding="utf-8"))["last_key"] == "AWSLogs/object-2.json.gz"

    module.main()
    assert checkpoints == ["", "", "AWSLogs/object-2.json.gz"]
    assert len(delivered) == 3


def test_m365_content_deduplication_survives_reload(tmp_path, monkeypatch):
    module = _load_collector_module("poll_m365_audit.py")
    state_path = tmp_path / "m365.json"
    fetches = []
    delivered = []

    def fetch(tenant_id, token, content_type, start, end, seen_uris):
        fetches.append((content_type, start, end, list(seen_uris)))
        if seen_uris:
            return [], seen_uris
        return [module.SAMPLE_EVENTS[0]], ["blob-digest"]

    monkeypatch.setenv("SIEM_KEY", "test-key")
    monkeypatch.setenv("M365_TENANT_ID", "tenant")
    monkeypatch.setenv("M365_CLIENT_ID", "client")
    monkeypatch.setenv("M365_CLIENT_SECRET", "secret")
    monkeypatch.setattr(module, "_get_oauth_token", lambda *args: "token")
    monkeypatch.setattr(module, "_fetch_o365_content", fetch)
    monkeypatch.setattr(module, "_post_to_cybercore", lambda events, *args: delivered.extend(events))
    monkeypatch.setattr(sys, "argv", ["poll_m365_audit.py", "--state-file", str(state_path)])

    module.main()
    module.main()

    assert len(delivered) == 1
    assert len(fetches) == 6
    assert fetches[3][3] == ["blob-digest"]
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert state["seen_content_uris"] == ["blob-digest"]
    assert state["window_end"]


def test_m365_content_uris_are_hashed_and_fetched_once(monkeypatch):
    module = _load_collector_module("poll_m365_audit.py")
    uri = "https://content.example/blob?credential=do-not-persist"
    requests = []

    class Response:
        def __init__(self, payload):
            self.payload = json.dumps(payload).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return self.payload

    def urlopen(request, timeout):
        requests.append(request.full_url)
        if request.full_url.startswith("https://content.example/"):
            return Response([module.SAMPLE_EVENTS[0]])
        return Response([{"contentUri": uri}])

    monkeypatch.setattr(module.urllib.request, "urlopen", urlopen)
    seen = []
    first, seen = module._fetch_o365_content("tenant", "token", "Audit.Exchange", "start", "end", seen)
    second, seen = module._fetch_o365_content("tenant", "token", "Audit.Exchange", "start", "end", seen)

    assert len(first) == 1
    assert second == []
    assert requests.count(uri) == 1
    assert len(seen) == 1
    assert uri not in seen[0]
    assert "do-not-persist" not in seen[0]


def test_yara_deduplication_survives_reload_and_detects_changed_files(tmp_path):
    module = _load_collector_module("watch_yara.py")
    state_store = _load_collector_module("state_store.py")
    target = tmp_path / "payload.bin"
    target.write_bytes(b"MZ" + b"\x00" * 20_000)
    state_path = tmp_path / "yara.json"
    rules = COLLECTOR_ROOT / "yara" / "cybercore_evasion.yar"

    first, seen = module._scan_paths([str(tmp_path)], 1_000_000, rules, None, {})
    assert len(first) == 1
    state_store.save_state(state_path, {"seen": seen})

    reloaded = state_store.load_state(state_path)["seen"]
    second, seen = module._scan_paths([str(tmp_path)], 1_000_000, rules, None, reloaded)
    assert second == []

    target.write_bytes(target.read_bytes() + b"changed")
    third, seen = module._scan_paths([str(tmp_path)], 1_000_000, rules, None, seen)
    assert len(third) == 1
    assert third[0]["source_type"] == "yara"


SERVICE_PROFILES = (
    "fluent-bit.yaml",
    "fluent-bit.no-security.yaml",
    "fluent-bit.tails-only.yaml",
    "fluent-bit-windows-lab.yaml",
    "fluent-bit-windows-etw.yaml",
    "fluent-bit-linux.yaml",
    "fluent-bit-linux-docker.yaml",
    "fluent-bit-ndr.yaml",
    "fluent-bit-validation.yaml",
)


@pytest.mark.parametrize("filename", SERVICE_PROFILES)
def test_collector_retry_backoff_is_capped(filename):
    # Outputs use retry_limit: false, so Fluent Bit's default backoff
    # (base 5 s, cap 2000 s) can leave about 30 minutes between retries
    # after an API outage. Every profile must cap the wait.
    import yaml

    text = (ROOT / "collector" / filename).read_text(encoding="utf-8-sig")
    service = yaml.safe_load(text)["service"]
    assert int(service["scheduler.base"]) >= 1
    assert int(service["scheduler.cap"]) <= 60
    assert int(service["scheduler.base"]) <= int(service["scheduler.cap"])
