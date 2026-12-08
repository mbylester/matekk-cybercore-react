"""Rule-to-technique mapping against the pinned ATT&CK Enterprise snapshot."""
from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import OrderedDict, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.exc import DBAPIError

from ..core.config import MITRE_COVERAGE_CACHE_TTL_SECONDS
from ..repositories import database
from ..rules.rule import CORRELATION
from ..rules.rule_lifecycle import default_enabled
from ..services.detection_engine import THREAT_INTEL_RULE
from ..rules.converted_rules import load_converted_rules
from .correlation_engine import correlation_engine
from .mitre_coverage import (
    ATTACK_DATA_PATH,
    ATTACK_RELEASE,
    ATTACK_VERSION,
    _collect_all_rules,
    _rule_mitre_ids,
)

SOURCE_ORDER = ("sigma", "correlation", "threat-intel")
EFFECTIVENESS_DISCLAIMER = (
    "Coverage reflects detection rules mapped to ATT&CK techniques; "
    "it does not verify detection effectiveness."
)
TACTICS = (
    ("reconnaissance", "Reconnaissance"),
    ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
)
_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_CORRELATION_IDS = {
    int(rule["id"])
    for rule in [*CORRELATION.values(), *correlation_engine.rules]
}
_HEARTBEAT_RULE = load_converted_rules()["heartbeat"]
_CORRELATION_IDS.add(int(_HEARTBEAT_RULE["id"]))
_MAX_MATRIX_CACHE_ENTRIES = 64
_MATRIX_CACHE: OrderedDict[
    tuple[str, str, tuple[str, ...], bool],
    tuple[float, dict[str, Any], dict[str, Any]],
] = OrderedDict()
_MATRIX_CACHE_LOCK = threading.Lock()


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: int, clock=time.monotonic):
        self.limit = limit
        self.window_seconds = window_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._requests: dict[str, deque[float]] = {}

    def consume(self, identity: str) -> int:
        now = self.clock()
        with self._lock:
            requests = self._requests.setdefault(identity, deque())
            cutoff = now - self.window_seconds
            while requests and requests[0] <= cutoff:
                requests.popleft()
            if len(requests) >= self.limit:
                return max(1, math.ceil(requests[0] + self.window_seconds - now))
            requests.append(now)
            if len(self._requests) > 10_000:
                self._requests = {
                    key: values
                    for key, values in self._requests.items()
                    if values and values[-1] > cutoff
                }
            return 0


mitre_rate_limiter = SlidingWindowLimiter(limit=120, window_seconds=60)


def _read_snapshot() -> dict[str, Any]:
    return json.loads(ATTACK_DATA_PATH.read_text(encoding="utf-8"))


def _source_category(rule: dict[str, Any]) -> str:
    source = str(rule.get("source") or "").casefold()
    rule_id = int(rule["id"])
    if source == "threat-intel" or rule_id == int(THREAT_INTEL_RULE["id"]):
        return "threat-intel"
    if source == "correlation" or rule_id in _CORRELATION_IDS:
        return "correlation"
    return "sigma"


def _all_rules() -> list[dict[str, Any]]:
    heartbeat_rule = {
        "id": int(_HEARTBEAT_RULE["id"]),
        "desc": _HEARTBEAT_RULE["title"],
        "title": _HEARTBEAT_RULE["title"],
        "source": "correlation",
        "platform": None,
        "mitre": list(_HEARTBEAT_RULE["mitre"]),
        "metadata": {
            "runtime_type": "heartbeat",
            "source_id": "hardcoded-correlation-9215",
        },
    }
    rules_by_id = {
        int(rule["id"]): rule
        for rule in [*_collect_all_rules(), heartbeat_rule, THREAT_INTEL_RULE]
    }
    return list(rules_by_id.values())


def normalize_sources(sources: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    if not sources:
        return SOURCE_ORDER
    normalized = {str(source).strip().casefold() for source in sources}
    invalid = normalized - set(SOURCE_ORDER)
    if invalid:
        raise ValueError("source must be sigma, correlation, or threat-intel")
    return tuple(source for source in SOURCE_ORDER if source in normalized)


def normalize_environment(environment: str | None) -> str:
    selected = (environment or "dev").strip().casefold()
    if selected not in {"dev", "test", "prod"}:
        raise ValueError("environment must be dev, test, or prod")
    return selected


def is_valid_technique_id(technique_id: str) -> bool:
    return bool(_TECHNIQUE_ID.fullmatch(technique_id))


def is_statement_timeout(exc: DBAPIError) -> bool:
    original = getattr(exc, "orig", exc)
    sqlstate = getattr(original, "sqlstate", None) or getattr(original, "pgcode", None)
    message = str(original).casefold()
    return sqlstate == "57014" or "statement timeout" in message or "query canceled" in message


def _active_suppressions(suppressions: list[dict[str, Any]]) -> dict[int, int]:
    now = datetime.now(timezone.utc)
    by_rule: dict[int, int] = defaultdict(int)
    for record in suppressions:
        if not record.get("active"):
            continue
        expires_at = record.get("expires_at")
        if isinstance(expires_at, str):
            try:
                expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                if expiry <= now:
                    continue
            except ValueError:
                pass
        try:
            by_rule[int(record["rule_id"])] += 1
        except (KeyError, TypeError, ValueError):
            continue
    return dict(by_rule)


def _tuning_summary(tuning: Any) -> dict[str, Any]:
    if not isinstance(tuning, dict):
        tuning = {}
    allowlist = tuning.get("allowlist")
    allowlist_fields = sorted(
        str(field) for field, values in allowlist.items()
        if isinstance(allowlist, dict) and isinstance(values, list)
    ) if isinstance(allowlist, dict) else []
    allowlist_value_count = sum(
        len(values) for values in allowlist.values() if isinstance(values, list)
    ) if isinstance(allowlist, dict) else 0
    return {
        "threshold": tuning.get("threshold"),
        "window_seconds": tuning.get("window_seconds"),
        "min_confidence": tuning.get("min_confidence"),
        "allowlist_fields": allowlist_fields,
        "allowlist_value_count": allowlist_value_count,
    }


def _rule_record(
    rule: dict[str, Any],
    states: dict[str, dict[str, Any]],
    environment: str,
    suppression_counts: dict[int, int],
) -> dict[str, Any]:
    rule_id = int(rule["id"])
    state = states.get(str(rule_id), {})
    enabled = state.get("enabled")
    if not isinstance(enabled, bool):
        enabled = default_enabled(rule_id, environment)
    return {
        "rule_id": rule_id,
        "title": str(rule.get("desc") or rule.get("title") or f"Rule {rule_id}"),
        "source": _source_category(rule),
        "engine_source": rule.get("source"),
        "platform": rule.get("platform"),
        "enabled": enabled,
        "tuning": _tuning_summary(state.get("tuning")),
        "active_suppression_count": suppression_counts.get(rule_id, 0),
        "last_fired_at": None,
        "hit_count": None,
        "activity_available": False,
    }


def assemble_matrix(
    *,
    rules: list[dict[str, Any]],
    reference: dict[str, Any],
    rule_states: dict[str, dict[str, Any]],
    suppressions: list[dict[str, Any]],
    environment: str,
    sources: tuple[str, ...],
    include_subtechniques: bool,
) -> dict[str, Any]:
    technique_items = reference.get("techniques", [])
    techniques_by_id = {
        item["id"]: item for item in technique_items if _TECHNIQUE_ID.fullmatch(item.get("id", ""))
    }
    mapped_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    unmapped_rules = []
    unknown_mappings: dict[str, set[int]] = defaultdict(set)
    source_counts: dict[str, int] = defaultdict(int)
    selected_sources = set(sources)

    for rule in rules:
        category = _source_category(rule)
        if category not in selected_sources:
            continue
        rule_id = int(rule["id"])
        source_counts[category] += 1
        technique_ids = _rule_mitre_ids(rule)
        known_ids = []
        for technique_id in technique_ids:
            if technique_id in techniques_by_id:
                mapped_by_id[technique_id].append(rule)
                known_ids.append(technique_id)
            else:
                unknown_mappings[technique_id].add(rule_id)
        if not known_ids:
            unmapped_rules.append({
                "rule_id": rule_id,
                "title": str(rule.get("desc") or rule.get("title") or f"Rule {rule_id}"),
                "source": category,
                "unknown_technique_ids": [
                    technique_id for technique_id in technique_ids
                    if technique_id not in techniques_by_id
                ],
            })

    suppression_counts = _active_suppressions(suppressions)
    rules_by_id = {
        int(rule["id"]): rule for rules_for_technique in mapped_by_id.values() for rule in rules_for_technique
    }
    rule_records = {
        rule_id: _rule_record(rule, rule_states, environment, suppression_counts)
        for rule_id, rule in rules_by_id.items()
    }
    children_by_parent: dict[str, list[str]] = defaultdict(list)
    for item in technique_items:
        parent = item.get("parent")
        if parent in techniques_by_id:
            children_by_parent[parent].append(item["id"])

    rows_by_id: dict[str, dict[str, Any]] = {}
    for technique_id, item in techniques_by_id.items():
        direct_rules = sorted(
            {int(rule["id"]): rule for rule in mapped_by_id.get(technique_id, [])}.values(),
            key=lambda rule: int(rule["id"]),
        )
        child_ids = sorted(children_by_parent.get(technique_id, []))
        child_rules = [
            rule
            for child_id in child_ids
            for rule in mapped_by_id.get(child_id, [])
        ] if not item.get("subtechnique") else []
        all_rules_by_id = {
            int(rule["id"]): rule for rule in [*direct_rules, *child_rules]
        }
        direct_records = [rule_records[int(rule["id"])] for rule in direct_rules]
        all_records = [
            rule_records[rule_id] for rule_id in sorted(all_rules_by_id)
        ]
        enabled_records = [record for record in all_records if record["enabled"]]
        disabled_records = [record for record in all_records if not record["enabled"]]
        suppressed_records = [
            record for record in all_records if record["active_suppression_count"]
        ]
        child_missing = [
            child_id for child_id in child_ids
            if not any(
                rule_records[int(rule["id"])]["enabled"]
                and not rule_records[int(rule["id"])]["active_suppression_count"]
                for rule in mapped_by_id.get(child_id, [])
            )
        ]
        reasons = []
        if not all_records:
            state = "none"
        else:
            if not enabled_records:
                reasons.append("all_mapped_rules_disabled")
            if suppressed_records:
                reasons.append("scope_suppression_active")
            if child_missing:
                reasons.append("subtechnique_mapping_incomplete")
            state = "partial" if reasons else "covered"
        if item.get("subtechnique") and all_records and not enabled_records:
            state = "partial"

        child_covered = len(child_ids) - len(child_missing)
        rows_by_id[technique_id] = {
            "id": technique_id,
            "name": item.get("name", ""),
            "tactic": item.get("tactic"),
            "tactics": list(item.get("tactics") or ([item["tactic"]] if item.get("tactic") else [])),
            "is_subtechnique": bool(item.get("subtechnique")),
            "parent_id": item.get("parent"),
            "platforms": list(item.get("platforms", [])),
            "coverage_state": state,
            "partial_reasons": reasons,
            "direct_rule_ids": sorted(int(rule["id"]) for rule in direct_rules),
            "rollup_rule_ids": sorted(
                set(int(rule["id"]) for rule in child_rules) - set(int(rule["id"]) for rule in direct_rules)
            ),
            "mapped_rule_ids": sorted(all_rules_by_id),
            "enabled_rule_ids": sorted(record["rule_id"] for record in enabled_records),
            "disabled_rule_ids": sorted(record["rule_id"] for record in disabled_records),
            "suppressed_rule_ids": sorted(record["rule_id"] for record in suppressed_records),
            "enabled_rule_count": len(enabled_records),
            "disabled_rule_count": len(disabled_records),
            "suppressed_rule_count": len(suppressed_records),
            "subtechnique_summary": {
                "total": len(child_ids),
                "with_enabled_rules": child_covered,
                "missing_or_disabled_ids": child_missing,
            } if child_ids else None,
        }

    if not include_subtechniques:
        rows_by_id = {
            technique_id: row for technique_id, row in rows_by_id.items()
            if not row["is_subtechnique"]
        }

    ordered_tactics = []
    tactic_by_id = dict(TACTICS)
    snapshot_tactics = {
        tactic for item in technique_items for tactic in item.get("tactics", [])
    }
    extra_tactics = sorted(snapshot_tactics - set(tactic_by_id))
    for index, (tactic_id, tactic_name) in enumerate(
        [*TACTICS, *((tactic_id, tactic_id.replace("-", " ").title()) for tactic_id in extra_tactics)]
    ):
        tactic_rows = [
            row for row in rows_by_id.values() if tactic_id in row["tactics"]
        ]
        tactic_rows.sort(key=lambda row: row["id"])
        ordered_tactics.append({
            "id": tactic_id,
            "name": tactic_name,
            "order": index + 1,
            "techniques": tactic_rows,
        })

    rows = list(rows_by_id.values())
    subtechniques = [row for row in rows if row["is_subtechnique"]]
    all_mapped_rule_ids = {
        rule_id for row in rows for rule_id in row["mapped_rule_ids"]
    }
    total_rules = sum(source_counts.values())
    unknown_mappings_list = [
        {
            "technique_id": technique_id,
            "rule_ids": sorted(rule_ids),
        }
        for technique_id, rule_ids in sorted(unknown_mappings.items())
    ]
    return {
        "mode": "live",
        "attack_version": ATTACK_VERSION,
        "attack_release": ATTACK_RELEASE,
        "source_snapshot": {
            "path": str(ATTACK_DATA_PATH.name),
            "source": reference.get("source"),
            "revision": reference.get("source_revision"),
            "collection_modified": reference.get("collection_modified"),
            "domain": reference.get("domain"),
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "cache_ttl_seconds": MITRE_COVERAGE_CACHE_TTL_SECONDS,
        "filters": {
            "sources": list(sources),
            "environment": environment,
            "include_subtechniques": include_subtechniques,
        },
        "definitions": {
            "covered": "At least one enabled mapped rule; parent techniques also require an enabled mapped rule for every listed sub-technique.",
            "partial": "Mapped rules are disabled, have an active scope-specific suppression, or parent sub-technique mapping is incomplete.",
            "none": "No rule maps to this technique in the selected source filter.",
            "effectiveness": EFFECTIVENESS_DISCLAIMER,
        },
        "summary": {
            "total_techniques": len(rows),
            "total_rules": total_rules,
            "covered": sum(row["coverage_state"] == "covered" for row in rows),
            "partial": sum(row["coverage_state"] == "partial" for row in rows),
            "none": sum(row["coverage_state"] == "none" for row in rows),
            "mapped_rule_count": len(all_mapped_rule_ids),
            "unmapped_rule_count": len(unmapped_rules),
            "unknown_mapping_count": len(unknown_mappings_list),
            "subtechnique_total": len(subtechniques),
            "subtechniques_with_rules": sum(
                bool(row["direct_rule_ids"]) for row in subtechniques
            ),
            "subtechnique_percentage": round(
                100 * sum(bool(row["direct_rule_ids"]) for row in subtechniques)
                / len(subtechniques),
                1,
            ) if subtechniques else 0,
        },
        "source_rule_counts": {
            source: source_counts.get(source, 0) for source in sources
        },
        "unmapped_rules": sorted(unmapped_rules, key=lambda rule: rule["rule_id"]),
        "unknown_mappings": unknown_mappings_list,
        "tactics": ordered_tactics,
    }


def clear_matrix_cache() -> None:
    with _MATRIX_CACHE_LOCK:
        _MATRIX_CACHE.clear()


def get_matrix(
    *,
    actor_id: str,
    environment: str,
    sources: tuple[str, ...],
    include_subtechniques: bool,
) -> dict[str, Any]:
    return get_matrix_snapshot(
        actor_id=actor_id,
        environment=environment,
        sources=sources,
        include_subtechniques=include_subtechniques,
    )[0]


def get_matrix_snapshot(
    *,
    actor_id: str,
    environment: str,
    sources: tuple[str, ...],
    include_subtechniques: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    cache_key = (actor_id, environment, sources, include_subtechniques)
    now = time.monotonic()
    with _MATRIX_CACHE_LOCK:
        cached = _MATRIX_CACHE.get(cache_key)
        if cached and now - cached[0] < MITRE_COVERAGE_CACHE_TTL_SECONDS:
            _MATRIX_CACHE.move_to_end(cache_key)
            return cached[1], cached[2]
        _MATRIX_CACHE.pop(cache_key, None)

    inputs = database.get_mitre_coverage_inputs(environment)
    matrix = assemble_matrix(
        rules=_all_rules(),
        reference=_read_snapshot(),
        rule_states=inputs["rule_states"],
        suppressions=inputs["suppressions"],
        environment=environment,
        sources=sources,
        include_subtechniques=include_subtechniques,
    )
    with _MATRIX_CACHE_LOCK:
        _MATRIX_CACHE[cache_key] = (time.monotonic(), matrix, inputs)
        _MATRIX_CACHE.move_to_end(cache_key)
        while len(_MATRIX_CACHE) > _MAX_MATRIX_CACHE_ENTRIES:
            _MATRIX_CACHE.popitem(last=False)
    return matrix, inputs


def get_technique(
    matrix: dict[str, Any],
    inputs: dict[str, Any],
    technique_id: str,
) -> dict[str, Any] | None:
    rules_by_id = {
        int(rule["id"]): rule for rule in [*_all_rules(), THREAT_INTEL_RULE]
    }
    suppression_counts = _active_suppressions(inputs["suppressions"])
    states = inputs["rule_states"]
    for tactic in matrix["tactics"]:
        for technique in tactic["techniques"]:
            if technique["id"] == technique_id:
                direct_ids = set(technique["direct_rule_ids"])
                all_ids = set(technique["mapped_rule_ids"])
                rule_details = [
                    _rule_record(
                        rules_by_id[rule_id],
                        states,
                        matrix["filters"]["environment"],
                        suppression_counts,
                    )
                    for rule_id in sorted(all_ids)
                    if rule_id in rules_by_id
                ]
                return {
                    "technique": technique,
                    "rules": rule_details,
                    "mapping": {
                        "direct_rule_ids": sorted(direct_ids),
                        "rollup_rule_ids": sorted(all_ids - direct_ids),
                        "parent_rollup": bool(technique["subtechnique_summary"]),
                    },
                    "mode": matrix["mode"],
                    "attack_release": matrix["attack_release"],
                    "filters": matrix["filters"],
                }
    return None


def build_navigator_layer(
    matrix: dict[str, Any],
    *,
    state_filter: str = "all",
    query: str = "",
) -> dict[str, Any]:
    if state_filter not in {"all", "covered", "partial", "none"}:
        raise ValueError("state must be all, covered, partial, or none")
    normalized_query = query.strip().casefold()
    techniques = {
        technique["id"]: technique
        for tactic in matrix["tactics"]
        for technique in tactic["techniques"]
    }
    layers = []
    for technique_id, technique in sorted(techniques.items()):
        state = technique["coverage_state"]
        searchable = " ".join(
            str(value)
            for value in [
                technique["id"],
                technique["name"],
                technique.get("tactic"),
                technique.get("parent_id"),
                technique["coverage_state"],
                *technique["mapped_rule_ids"],
            ]
            if value is not None
        ).casefold()
        if state_filter != "all" and state != state_filter:
            continue
        if normalized_query and normalized_query not in searchable:
            continue
        score = {"covered": 100, "partial": 50, "none": 0}[state]
        rule_ids = technique["mapped_rule_ids"]
        source_text = ", ".join(matrix["filters"]["sources"])
        comment = (
            f"State: {state}; mapped rule IDs: {', '.join(map(str, rule_ids)) or 'none'}; "
            f"enabled rule IDs: {', '.join(map(str, technique['enabled_rule_ids'])) or 'none'}; "
            f"disabled rule IDs: {', '.join(map(str, technique['disabled_rule_ids'])) or 'none'}; "
            f"scope-suppressed rule IDs: {', '.join(map(str, technique['suppressed_rule_ids'])) or 'none'}; "
            f"source filter: {source_text}. Mapping only; not effectiveness evidence."
        )
        layers.append({
            "techniqueID": technique_id,
            "score": score,
            "color": {"covered": "#34D399", "partial": "#FBBF24", "none": "#64748B"}[state],
            "comment": comment,
            "enabled": technique["enabled_rule_count"] > 0,
        })
    unknown_ids = [
        item["technique_id"] for item in matrix["unknown_mappings"]
    ]
    unmapped_rule_ids = [
        str(item["rule_id"]) for item in matrix["unmapped_rules"]
    ]
    snapshot = matrix["source_snapshot"]
    description = (
        f"Rule mapping only; not evidence of telemetry or detection effectiveness. "
        f"ATT&CK {matrix['attack_release']} Enterprise snapshot: {snapshot['source']} "
        f"(revision {snapshot['revision']}, collection modified {snapshot['collection_modified']}). "
        "Update procedure and license notice: docs/detection/MITRE_HEATMAP.md. "
        f"Source filters: {', '.join(matrix['filters']['sources'])}; environment: "
        f"{matrix['filters']['environment']}; unmapped rule IDs: "
        f"{', '.join(unmapped_rule_ids) or 'none'}; unknown technique IDs: "
        f"{', '.join(unknown_ids) or 'none'}. "
        "MITRE notice: © 2021 The MITRE Corporation. This work is reproduced and "
        "distributed with the permission of The MITRE Corporation."
    )
    return {
        "name": "MATEKK CyberCore - ATT&CK Rule Mapping",
        "versions": {
            "attack": ATTACK_VERSION,
            "navigator": "5.1.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": (
            f"{EFFECTIVENESS_DISCLAIMER} {description} Coverage-state filter: {state_filter}; "
            f"search: {query.strip() or 'none'}."
        ),
        "filters": {},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
        },
        "hideDisabled": False,
        "techniques": layers,
    }
