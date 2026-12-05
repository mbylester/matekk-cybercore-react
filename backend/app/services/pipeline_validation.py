"""One-event, synthetic end-to-end validation through the Fluent Bit pipeline."""
from __future__ import annotations

import ipaddress
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from ..ingestion.normalization import normalize_event
from ..models.detection import Batch
from ..repositories import database
from ..rules.sigma_loader import load_sigma_rules

RULE_ID = 5941
TECHNIQUE_ID = "T1590.005"
HOSTNAME = "validation-lab"
AGENT_ID = "validation-lab"
FLUENT_BIT_URL = os.getenv(
    "FLUENT_BIT_VALIDATION_URL",
    "http://fluent-bit-validation:9880/validation.events",
)
POLL_SECONDS = 20


def _test_net_ip(network: str) -> str:
    subnet = ipaddress.ip_network(network)
    address = int(subnet.network_address) + 1 + secrets.randbelow(subnet.num_addresses - 2)
    return str(ipaddress.ip_address(address))


def _step(name: str, status: str, detail: str) -> dict[str, str]:
    return {"name": name, "status": status, "detail": detail}


def run_pipeline_validation() -> dict[str, Any]:
    """Send a marker event through Fluent Bit and verify the persisted alert."""
    run_id = secrets.token_hex(6)
    source_ip = _test_net_ip("198.51.100.0/24")
    target_ip = _test_net_ip("203.0.113.0/24")
    started = datetime.now(timezone.utc)
    marker = f"WAF_PORT_SWEEP validation_id={run_id} allowlisted=false ports=22,80,443"
    event = {
        "timestamp": started.timestamp(),
        "log": marker,
        "source_type": "firewall",
        "platform": "generic",
        "channel": "firewall",
        "synthetic": True,
        "src_ip": source_ip,
        "dst_ip": target_ip,
        "source_ip": source_ip,
        "destination_ip": target_ip,
        "validation_id": run_id,
    }
    steps = [
        _step("Rule preflight", "pending", "Checking the loaded WAF sweep rule."),
        _step("Fluent Bit", "pending", "Sending one synthetic record to the private intake."),
        _step("Alert creation", "pending", "Waiting for the ingested event to be evaluated."),
        _step("IP fields", "pending", "Checking source and destination IP on the alert."),
    ]

    rule = next((item for item in load_sigma_rules() if item["id"] == RULE_ID), None)
    if rule is None:
        steps[0] = _step("Rule preflight", "failed", f"Rule {RULE_ID} is not loaded.")
        return _result(run_id, source_ip, target_ip, steps, None, "failed")

    preflight_batch = Batch(
        agent_id=AGENT_ID,
        hostname=HOSTNAME,
        events=[normalize_event(event, hostname=HOSTNAME)],
    )
    if not rule["matcher"](preflight_batch.events[0]):
        steps[0] = _step("Rule preflight", "failed", "The synthetic event did not match the loaded rule.")
        return _result(run_id, source_ip, target_ip, steps, None, "failed")
    steps[0] = _step("Rule preflight", "passed", f"Rule {RULE_ID} matched; ATT&CK {TECHNIQUE_ID}.")

    try:
        response = httpx.post(FLUENT_BIT_URL, json=event, timeout=4.0)
    except httpx.RequestError:
        steps[1] = _step(
            "Fluent Bit", "failed",
            "Private Fluent Bit intake is unavailable. Start the validation collector and retry.",
        )
        return _result(run_id, source_ip, target_ip, steps, None, "failed")
    if response.status_code not in (200, 201, 204):
        steps[1] = _step("Fluent Bit", "failed", f"Fluent Bit returned HTTP {response.status_code}.")
        return _result(run_id, source_ip, target_ip, steps, None, "failed")
    steps[1] = _step("Fluent Bit", "passed", f"Fluent Bit accepted the event (HTTP {response.status_code}).")

    alert = None
    deadline = time.monotonic() + POLL_SECONDS
    since = started - timedelta(seconds=2)
    while time.monotonic() < deadline:
        candidates = database.get_alerts(
            limit=25,
            synthetic=True,
            hostname=HOSTNAME,
            source_ip=source_ip,
            rule_id=RULE_ID,
            since=since,
        )
        alert = next(
            (item for item in candidates if run_id in str(item.get("log") or "")),
            None,
        )
        if alert is not None:
            break
        time.sleep(0.5)

    if alert is None:
        steps[2] = _step(
            "Alert creation", "failed",
            f"No matching alert appeared within {POLL_SECONDS} seconds; inspect the collector and worker logs.",
        )
        steps[3] = _step("IP fields", "skipped", "No alert was available to inspect.")
        return _result(run_id, source_ip, target_ip, steps, None, "failed")

    steps[2] = _step("Alert creation", "passed", f"Synthetic alert #{alert['id']} created for rule {RULE_ID}.")
    source_ok = alert.get("source_ip") == source_ip
    target_ok = alert.get("target_ip") == target_ip
    steps[3] = _step(
        "IP fields",
        "passed" if source_ok and target_ok else "failed",
        f"Source {alert.get('source_ip') or 'missing'}; destination {alert.get('target_ip') or 'missing'}.",
    )
    return _result(
        run_id, source_ip, target_ip, steps, alert,
        "passed" if source_ok and target_ok and alert.get("synthetic") is True else "failed",
    )


def _result(
    run_id: str,
    source_ip: str,
    target_ip: str,
    steps: list[dict[str, str]],
    alert: dict[str, Any] | None,
    status: str,
) -> dict[str, Any]:
    return {
        "id": run_id,
        "status": status,
        "synthetic": True,
        "technique_id": TECHNIQUE_ID,
        "rule_id": RULE_ID,
        "source_ip": source_ip,
        "target_ip": target_ip,
        "alert": alert,
        "steps": steps,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "note": "Synthetic TEST-NET event; verifies pipeline delivery and field mapping, not real-world detection efficacy.",
    }
