import sys
from datetime import datetime, timezone
from pathlib import Path

COLLECTOR_DIR = Path(__file__).resolve().parents[2] / "collector"
if str(COLLECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(COLLECTOR_DIR))

import poll_container_audit  # noqa: E402
import poll_preattack_cti  # noqa: E402
import watch_canary_honeypot  # noqa: E402
import watch_falco  # noqa: E402
import watch_pcap_tls_waf  # noqa: E402


def test_lookalike_domain_excludes_official_domains():
    assert poll_preattack_cti.is_lookalike_domain(
        "cybercore-sso-login.top", ["cybercore"], {"cybercore.local"}
    )
    assert not poll_preattack_cti.is_lookalike_domain(
        "portal.cybercore.local", ["cybercore"], {"cybercore.local"}
    )


def test_rdap_cache_and_rate_limit_budget(tmp_path):
    now = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)
    cache_file = tmp_path / "rdap_cache.json"
    cache = {
        "fresh-lookalike.xyz": {"age_days": 5, "checked_at": now.timestamp() - 60}
    }
    poll_preattack_cti.save_rdap_cache(cache_file, cache)
    loaded = poll_preattack_cti.load_rdap_cache(cache_file)

    budget = [0]
    assert (
        poll_preattack_cti.lookup_domain_age_days(
            "fresh-lookalike.xyz", loaded, budget=budget, now=now
        )
        == 5
    )
    assert (
        poll_preattack_cti.lookup_domain_age_days(
            "uncached-domain.xyz", loaded, budget=budget, now=now
        )
        is None
    )


def test_scanner_allowlist_suppresses_benign_scanners():
    lines = [
        "WAF_PORT_SWEEP scanner=Shodan src_ip=66.240.205.34",
        "WAF_PORT_SWEEP scanner=unknown src_ip=198.51.100.91 allowlisted=false",
        "EDGE_DNS_PROBE qtype=AXFR zone=cybercore.local src_ip=198.51.100.90",
        "HONEYPOT_HIT service=cowrie_ssh action=banner_grab client_fingerprint=SSH-2.0-libssh",
    ]
    events = watch_canary_honeypot.filter_waf_lines(lines)
    assert len(events) == 3
    assert all("Shodan" not in ev["log"] for ev in events)
    assert len(poll_preattack_cti.sample_events()) == 7
    assert len(watch_canary_honeypot.sample_events()) == 5
    assert len(poll_container_audit.sample_events()) == 12


def test_docker_event_parser_maps_exec_oom_and_untrusted_image():
    exec_ev = poll_container_audit.parse_docker_event(
        '{"Type":"container","Action":"exec_start: /bin/sh","Actor":{"ID":"abc123456789","Attributes":{"image":"nginx:latest","name":"web"}}}'
    )
    assert exec_ev is not None
    assert exec_ev["event_type"] == "container_admin_exec"

    oom_ev = poll_container_audit.parse_docker_event(
        '{"Type":"container","Action":"oom","Actor":{"ID":"def123456789","Attributes":{"image":"corp/api:v1","name":"api"}}}'
    )
    assert oom_ev is not None
    assert oom_ev["event_type"] == "container_resource_dos"

    untrusted_ev = poll_container_audit.parse_docker_event(
        '{"Type":"container","Action":"start","Actor":{"ID":"ghi123456789","Attributes":{"image":"evil.registry.top/miner:latest","name":"miner"}}}'
    )
    assert untrusted_ev is not None
    assert untrusted_ev["event_type"] == "container_untrusted_image"


def test_falco_parser_and_sample_events():
    ev = watch_falco.parse_falco_line(
        '{"rule":"Read sensitive file untrusted","priority":"Warning","output":"cat /etc/shadow","tags":["T1555"],"output_fields":{"proc.cmdline":"cat /etc/shadow","fd.name":"/etc/shadow"},"time":"2026-11-26T06:15:21Z"}'
    )
    assert ev is not None
    assert ev["source_type"] == "firewall"
    assert ev["platform"] == "generic"
    assert "FALCO_EDR" in ev["log"]
    assert len(watch_falco.sample_events()) == 3


def test_modsec_parser_entropy_and_sample_events():
    modsec_json = '{"transaction":{"client_ip":"172.16.20.99","messages":[{"message":"XSS Attack Detected via libinjection.","details":{"ruleId":"941100"}}]}}'
    ev = watch_pcap_tls_waf.parse_modsec_line(modsec_json)
    assert ev is not None
    assert ev["src_ip"] == "172.16.20.99"
    assert "MODSEC_XSS_ALERT" in ev["log"]
    assert "xss_attack=true" in ev["log"]
    assert "941100" in ev["log"]
    lfi_ev = watch_pcap_tls_waf.parse_modsec_line(
        '{"transaction":{"messages":[{"message":"Path Traversal","details":{"ruleId":"930100"}}]}}'
    )
    assert lfi_ev is not None and "MODSEC_LFI_ALERT" in lfi_ev["log"]
    scan_ev = watch_pcap_tls_waf.parse_modsec_line(
        '{"transaction":{"messages":[{"message":"Security Scanner","details":{"ruleId":"913100"}}]}}'
    )
    assert scan_ev is not None and "MODSEC_SCAN_ALERT" in scan_ev["log"]
    assert watch_pcap_tls_waf.shannon_entropy(bytes(range(256))) > 7.9
    assert len(watch_pcap_tls_waf.sample_events()) == 11


def test_cloud_saas_parser_and_sample_events():
    import watch_cloud_saas

    cloudtrail = '{"eventName":"CreateAccessKey","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.20","userIdentity":{"arn":"arn:aws:iam::123456789012:user/dev"}}'
    ev = watch_cloud_saas.parse_cloud_audit_line(cloudtrail)
    assert ev is not None
    assert ev["channel"] == "firewall"
    assert "CLOUD_AUDIT_ALERT" in ev["log"]
    assert "action=CreateAccessKey" in ev["log"]
    assert len(watch_cloud_saas.sample_events()) == 27


def test_netdev_snmp_parser_and_sample_events():
    import watch_network_device_snmp

    ev = watch_network_device_snmp.parse_netdev_line("SNMP_BULK_WALK oid=1.3.6.1.2.1 src=198.51.100.70")
    assert ev is not None
    assert ev["channel"] == "firewall"
    assert "snmp_mib_dump=true" in ev["log"]
    assert len(watch_network_device_snmp.sample_events()) == 12


def test_firmware_supplychain_dlp_parser_and_sample_events():
    import watch_firmware_supplychain_dlp

    ev = watch_firmware_supplychain_dlp.parse_integrity_line("TPM_PCR0_MISMATCH host=node1")
    assert ev is not None
    assert ev["channel"] == "firewall"
    assert "bootkit_detected=true" in ev["log"]
    assert len(watch_firmware_supplychain_dlp.sample_events()) == 19


def test_macos_endpoint_parser_and_sample_events():
    import watch_macos_endpoint

    ev = watch_macos_endpoint.parse_macos_line("xattr -d com.apple.quarantine /tmp/payload.app")
    assert ev is not None
    assert ev["channel"] == "firewall"
    assert "gatekeeper_bypass=true" in ev["log"]
    assert len(watch_macos_endpoint.sample_events()) == 17


def test_live_cti_apis_classifier_and_sample_events():
    import poll_live_cti_apis

    assert poll_live_cti_apis._classify_otx_pulse({"name": "New Botnet C2", "tags": ["botnet"]}) == "T1583.005"
    assert poll_live_cti_apis._classify_otx_pulse({"name": "CVE-2026 exploit", "tags": []}) == "T1588.005"
    ev = poll_live_cti_apis._make_event("T1583.003", "abuseipdb", "198.51.100.1", "cti-host")
    assert ev["channel"] == "firewall"
    assert "acquire_vps=true" in ev["log"]
    assert len(poll_live_cti_apis.sample_events()) == 53


def test_voip_vishing_parser_and_sample_events():
    import watch_voip_vishing

    ev = watch_voip_vishing.parse_voip_line("VISHING_MFA_RESET caller=+1-555-0199")
    assert ev is not None
    assert "vishing_initial_access=true" in ev["log"]
    assert len(watch_voip_vishing.sample_events()) == 2


def test_stream_modsec_lines_posts_immediately():
    sent = []
    lines = [
        "benign access log line\n",
        '{"transaction":{"messages":[{"message":"SQLi Detected","details":{"ruleId":"942100"}}]}}\n',
        "GET /org-chart HTTP/1.1\n",
    ]
    count = watch_pcap_tls_waf.stream_modsec_lines(lines, "waf-node", sent.append)
    assert count == 2
    assert len(sent) == 2
    assert "942100" in sent[0][0]["log"]
    assert "org_roles_scrape=true" in sent[1][0]["log"]
