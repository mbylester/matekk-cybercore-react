"""Generate a per-technique ATT&CK v14.1 detection gap register."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
ATTACK_DATA = BACKEND_ROOT / "app" / "data" / "attack_v14_techniques.json"
OUTPUT = REPO_ROOT / "docs" / "detection" / "MITRE_TECHNIQUE_GAP_REGISTER.md"

sys.path.insert(0, str(BACKEND_ROOT))
from app.services.mitre_coverage import get_mitre_coverage  # noqa: E402


PLATFORM_PROFILES: dict[str, tuple[str, str]] = {
    "Windows": (
        "WIN",
        "Sysmon, Windows Security auditing, PowerShell Operational logs; forward "
        "with WEF or the current Fluent Bit profile. Add an EDR source when "
        "process access, memory, or API-level visibility is required.",
    ),
    "Linux": (
        "LINUX",
        "auditd with source-specific rules, journald/auth logs, and the current "
        "Fluent Bit profile. Add an EDR/eBPF sensor only where the required "
        "process, file, or network detail is not emitted by configured audit.",
    ),
    "macOS": (
        "MAC",
        "Unified Logging plus an Endpoint Security-authorized endpoint sensor; "
        "use osquery for inventory/state, not as a substitute for event "
        "telemetry. Confirm required Apple entitlements and OS-version support.",
    ),
    "IaaS": (
        "CLOUD",
        "Provider control-plane audit logs: AWS CloudTrail, Azure Activity/"
        "Entra audit, and Google Cloud Audit Logs as applicable. Include identity, "
        "resource, and region/project context.",
    ),
    "Azure AD": (
        "ENTRA",
        "Microsoft Entra ID sign-in and audit logs, correlated with on-premises "
        "Active Directory domain-controller Security logs where hybrid identity "
        "is in scope.",
    ),
    "Office 365": (
        "M365",
        "Microsoft 365 Unified Audit Log and relevant Defender for Office 365 "
        "alerts; verify licensing, audit retention, workload coverage, and actor "
        "identity.",
    ),
    "Google Workspace": (
        "GOOGLE",
        "Google Workspace Admin audit, login, and Alert Center exports; verify "
        "API scopes, retention, actor, and application context.",
    ),
    "SaaS": (
        "SAAS",
        "The SaaS provider's supported administrative/audit API or export, "
        "optionally a CASB. Verify event coverage and identity mapping per "
        "vendor; there is no universal SaaS audit feed.",
    ),
    "Network": (
        "NETWORK",
        "Network-device syslog/configuration audit plus NetFlow/IPFIX; use Zeek "
        "for protocol metadata and Suricata for network IDS events where "
        "appropriate. TLS metadata does not reveal encrypted content.",
    ),
    "Containers": (
        "CONTAINER",
        "Kubernetes API audit logs and control-plane identity, plus Falco or an "
        "equivalent runtime sensor where container process/syscall visibility is "
        "required; correlate with node Linux telemetry.",
    ),
    "ESXi": (
        "ESXI",
        "Collect and retain vCenter/ESXi authentication, task, configuration, "
        "and host logs; forward through the supported syslog integration and "
        "correlate with virtualization inventory.",
    ),
    "Android": (
        "MOBILE",
        "Use an authorized Android Enterprise MDM/mobile-threat-defense export "
        "for the supported device fleet. Validate available event detail; mobile "
        "telemetry is not equivalent to desktop process auditing.",
    ),
    "iOS": (
        "MOBILE",
        "Use an authorized Apple MDM/mobile-threat-defense export for supported "
        "devices. Validate platform/API limitations; do not assume desktop-grade "
        "process telemetry is available.",
    ),
    "PRE": (
        "EXTERNAL",
        "Use authorized external attack-surface inventory, passive DNS, "
        "certificate-transparency/RDAP data, and vetted threat-intelligence "
        "feeds. Treat this as external context, not proof of an actor or intent.",
    ),
}

TACTIC_PROFILES: dict[str, tuple[str, str]] = {
    "reconnaissance": (
        "T-RECON",
        "Monitor only owned/authorized external assets using exposure inventory, "
        "passive DNS/certificate changes, and approved threat-intelligence "
        "sources; validate attribution and false positives.",
    ),
    "resource-development": (
        "T-RESOURCE",
        "Use vetted threat intelligence and external domain/certificate/"
        "infrastructure observations to enrich investigations; these sources "
        "rarely prove actor attribution on their own.",
    ),
    "initial-access": (
        "T-INITIAL",
        "Correlate email security, VPN/identity-provider sign-ins, WAF/reverse "
        "proxy, exposed-service, and endpoint process telemetry as relevant to "
        "the technique and deployment.",
    ),
    "execution": (
        "T-EXEC",
        "Capture process ancestry, image/hash/signature, command metadata subject "
        "to privacy policy, script/interpreter logs, and relevant image/module "
        "events; validate platform-specific required fields.",
    ),
    "persistence": (
        "T-PERSIST",
        "Audit account/group, service, task/scheduler, autorun/configuration, "
        "and relevant file changes; baseline approved software and administration "
        "activity.",
    ),
    "privilege-escalation": (
        "T-PRIV",
        "Collect privilege/token and account/group changes, privileged process "
        "execution, sudo/authentication records, and endpoint-security signals "
        "available on the target platform.",
    ),
    "defense-evasion": (
        "T-EVASION",
        "Collect audit-policy, security-service, log-clearing, process, file, "
        "and agent-tamper telemetry. Verify that source health survives attempts "
        "to stop or alter a local collector.",
    ),
    "credential-access": (
        "T-CRED",
        "Collect authentication outcomes, privileged access to credential stores, "
        "directory-service audit, and endpoint EDR process-access signals; "
        "protect sensitive event fields and access.",
    ),
    "discovery": (
        "T-DISCOVERY",
        "Collect process creation, identity/directory queries where available, "
        "DNS/network metadata, and cloud control-plane audit; establish benign "
        "administrative baselines.",
    ),
    "lateral-movement": (
        "T-LATERAL",
        "Correlate source and destination identity, logon/session events, remote "
        "service/process activity, and network flow across endpoints and identity "
        "systems.",
    ),
    "collection": (
        "T-COLLECT",
        "Use scoped file/share access audit, cloud/SaaS audit, and DLP/CASB "
        "telemetry when licensed and authorized; correlate actor, process, "
        "resource, and time without collecting unnecessary content.",
    ),
    "command-and-control": (
        "T-C2",
        "Correlate endpoint network connections with DNS, proxy, firewall, "
        "NetFlow/IPFIX, and Zeek/Suricata metadata; account for encryption, "
        "shared hosting, and legitimate software.",
    ),
    "exfiltration": (
        "T-EXFIL",
        "Correlate egress proxy/firewall/flow metadata with endpoint and "
        "cloud-storage audit; add DLP/CASB where authorized. Define privacy and "
        "content-inspection boundaries explicitly.",
    ),
    "impact": (
        "T-IMPACT",
        "Correlate process, file-integrity, service, backup, database, and "
        "availability telemetry. Test recovery monitoring without performing "
        "destructive actions.",
    ),
}

STATE_LABELS = {
    "covered": "Rule + named tests + configured telemetry; not independent validation",
    "partial": "Partial rule/test/telemetry evidence; inspect specific gap",
    "rule_without_test": "Rule mapped; named test reference missing",
    "telemetry_only": "Telemetry configured; mapped rule missing",
    "neither": "No mapped rule; documented telemetry alternatives unavailable",
    "telemetry_unassessed": "Technique-specific telemetry feasibility unassessed",
}


def _cell(value: Any) -> str:
    return str(value).replace("|", r"\|").replace("\n", " ").strip()


def _profiles_for(technique: dict[str, Any]) -> list[str]:
    profiles = {
        PLATFORM_PROFILES[platform][0]
        for platform in technique.get("platforms", [])
        if platform in PLATFORM_PROFILES
    }
    profiles.update(
        TACTIC_PROFILES[tactic][0]
        for tactic in technique.get("tactics", [])
        if tactic in TACTIC_PROFILES
    )
    if not profiles:
        profiles.add("REVIEW")
    return sorted(profiles)


def _gap(technique: dict[str, Any]) -> str:
    state = technique.get("coverage_state", "unknown")
    reasons = {
        "covered": "Rule, named tests, and configured telemetry are recorded",
        "partial": "Rule/test references exist but telemetry readiness is incomplete",
        "rule_without_test": "A mapped rule exists but named tests are missing",
        "telemetry_only": "Telemetry is configured but a mapped rule is missing",
        "neither": "No mapped rule and configured telemetry alternatives are unavailable",
        "telemetry_unassessed": "No rule; technique-specific telemetry feasibility is unassessed",
    }
    additions = {
        "covered": "Independent efficacy evidence is absent.",
        "partial": "Resolve telemetry/field gaps and evaluate efficacy.",
        "rule_without_test": "Add positive and benign negative tests.",
        "telemetry_only": "Implement a behavior-specific rule and tests.",
        "neither": "Establish a source and then implement/test a rule.",
        "telemetry_unassessed": "Assess required observables and source feasibility.",
    }
    reason = technique.get("reason") or reasons.get(state, "Reassess source and rule evidence")
    return f"{reason}; {additions.get(state, 'Reassess source and rule evidence.')}"


def _solution(technique: dict[str, Any]) -> str:
    state = technique.get("coverage_state", "unknown")
    if state == "covered":
        return "Run an independently reviewed, isolated evaluation; record expected/observed events, TP/FP/FN, limits, and provenance."
    if state == "partial":
        gaps = technique.get("telemetry_gaps") or []
        detail = ", ".join(str(item) for item in gaps[:2])
        suffix = f" Specific gap: {detail}." if detail else ""
        return "Verify configured sources and required fields on a disposable host, close missing telemetry, then add positive and benign negative tests." + suffix
    if state == "rule_without_test":
        return "Add named positive and benign negative fixtures for the mapped rule, then replay through normal ingestion and review evidence."
    if state == "telemetry_only":
        return "Implement a behavior-specific Sigma/backend rule using the required fields; add positive/negative tests and validate on observed events."
    return "Assess observable behavior and required fields; configure a source, verify an end-to-end event, then write and test a behavior-specific rule."


def _next_step(technique: dict[str, Any]) -> str:
    ids = ", ".join(str(rule_id) for rule_id in technique.get("rule_ids", []))
    rules = f"rule IDs {ids}" if ids else "no mapped rule"
    tests = len(technique.get("test_cases", []))
    sources = []
    for source in technique.get("telemetry", []):
        state = "configured" if source.get("configured") else "missing"
        event_ids = ",".join(str(item) for item in source.get("event_ids", []))
        sources.append(f"{source.get('channel')}:{event_ids} ({state})")
    telemetry = ", ".join(sources) if sources else "no technique-specific source recorded"
    return (
        f"{rules}; {tests} named test(s); {telemetry}; "
        "no reviewed evaluation evidence included in this generated snapshot"
    )


def build_document() -> str:
    attack = json.loads(ATTACK_DATA.read_text(encoding="utf-8"))
    coverage = get_mitre_coverage(profile_name="windows")
    summary = coverage["summary"]
    in_scope = summary["in_scope_techniques"]

    def coverage_ratio(value: int) -> str:
        percentage = 100 * value / in_scope if in_scope else 0
        return f"{value}/{in_scope} ({percentage:.1f}%)"

    if len(attack["techniques"]) != len(coverage["techniques"]):
        raise ValueError("ATT&CK reference and runtime coverage technique counts differ")
    coverage_by_id = {item["id"]: item for item in coverage["techniques"]}
    if set(coverage_by_id) != {item["id"] for item in attack["techniques"]}:
        raise ValueError("ATT&CK reference and runtime coverage IDs differ")
    techniques = attack["techniques"]
    lines = [
        "# MITRE ATT&CK Technique Detection Gap Register",
        "",
        "Status: **Open — per-technique work tracker, not a coverage or efficacy claim**",
        "Generated: **"
        + datetime.now(timezone.utc).date().isoformat()
        + "** from the repository's live backend coverage calculation.",
        f"Reference: **Enterprise ATT&CK {attack['release']}** "
        f"({len(techniques)} techniques; pinned revision "
        f"`{attack['source_revision']}`).",
        "",
        "## How to use this register",
        "",
        "This register gives every technique in the repository's pinned ATT&CK "
        "v14.1 Enterprise reference an explicit current evidence state, gap, "
        "defensive tool profile, and next closure step. The status is recomputed "
        "from the loaded rules, named test references, and configured source "
        "metadata when this file is generated. It is not proof that a collector "
        "is deployed, that events are arriving, or that a rule works against "
        "real behavior.",
        "",
        "A technique marked **Test-referenced** has a mapped rule, a named test, "
        "and compatible telemetry configured. This is not proof that the test "
        "passed or that a collector is deployed. This generated snapshot does "
        "not include reviewed evaluation records; consult the live Validation "
        "Center for independent validation evidence. A profile recommendation "
        "is a starting point for telemetry design, not a detection guarantee.",
        "",
        "Prioritize by your environment, telemetry prerequisites, risk, and "
        "validation cost—not by trying to claim all 625 techniques at once. "
        "Keep unsupported platforms and unavailable telemetry explicitly "
        "unassessed.",
        "",
        "## Snapshot",
        "",
        "| Measure | Current value |",
        "|---|---:|",
        f"| Techniques in pinned reference | {summary['total_techniques']} |",
        f"| Not applicable / out of scope | {summary['out_of_scope']} |",
        f"| In-scope techniques | {in_scope} |",
        f"| Runtime rule IDs | {summary['total_rules']} |",
        f"| Rule IDs mapped to valid ATT&CK techniques | {summary['mapped_rules']} |",
        f"| Unmapped rule IDs | {summary['unmapped_rules']} |",
        f"| Rule-mapped techniques (claimed) | {coverage_ratio(summary['claimed_covered'])} |",
        f"| Test-referenced (rule + named test + compatible telemetry) | {coverage_ratio(summary['test_referenced_covered'])} |",
        f"| Independently validated | {coverage_ratio(summary['independently_validated_covered'])} |",
    ]
    state_labels = {"covered": "test_referenced", "not_applicable": "out_of_scope"}
    for state, count in summary["by_state"].items():
        lines.append(f"| `{state_labels.get(state, state)}` | {count} |")
    lines.extend(
        [
            "",
            "The state counts above are dynamic catalog checks. They do not prove "
            "live source health or field completeness. Compare them with "
            "[DETECTION_GAP_REGISTER.md](./DETECTION_GAP_REGISTER.md), which "
            "contains broader validation and operational gaps.",
            "",
            "## Defensive tool profiles",
            "",
            "Every technique row references one or more platform and tactic "
            "profiles below. Use only profiles applicable to the environment, "
            "and confirm the exact event IDs, fields, licensing, privacy impact, "
            "and retention before deployment.",
            "",
            "| Profile | Suggested solution/tools |",
            "|---|---|",
        ]
    )
    profile_rows: dict[str, str] = {
        "REVIEW": "Review the ATT&CK procedure and identify observable behavior, required fields, and a feasible source before selecting tools.",
    }
    profile_rows.update(
        {code: details for code, details in PLATFORM_PROFILES.values()}
    )
    profile_rows.update(
        {code: details for code, details in TACTIC_PROFILES.values()}
    )
    for code in sorted(profile_rows):
        lines.append(f"| `{code}` | {_cell(profile_rows[code])} |")

    lines.extend(
        [
            "",
            "For rule authoring and validation, use Sigma with the repository's "
            "pySigma validation/conversion path and the backend's positive and "
            "negative fixture tests. Use ATT&CK Navigator to visualize reviewed "
            "status. Use Atomic Red Team or another reviewed simulation only "
            "when the exact test is approved, non-destructive, and run in an "
            "isolated, authorized lab; never use a test reference as proof that "
            "a live detection is effective.",
            "",
            "## Per-technique work list",
            "",
            "| ID | Technique | Tactic(s) | ATT&CK platforms | Current catalog evidence | Gap to close | Suggested profiles | Next step / acceptance evidence |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )

    for reference in techniques:
        observed = coverage_by_id.get(reference["id"], {})
        tactics = reference.get("tactics") or [reference.get("tactic", "")]
        state = observed.get("coverage_state", "not_in_runtime_catalog")
        status = STATE_LABELS.get(state, "Reassess current catalog mapping")
        current = f"{status}; {_next_step(observed)}"
        platforms = ", ".join(reference.get("platforms", [])) or "Not specified"
        tactic_text = ", ".join(tactics)
        lines.append(
            "| "
            + " | ".join(
                _cell(value)
                for value in (
                    reference["id"],
                    reference["name"],
                    tactic_text,
                    platforms,
                    current,
                    _gap({**observed, "coverage_state": state}),
                    ", ".join(f"`{code}`" for code in _profiles_for(reference)),
                    _solution({**observed, "coverage_state": state}),
                )
            )
            + " |"
        )

    lines.extend(
        [
            "",
            "## Closure criteria for a technique",
            "",
            "Do not mark a technique complete until the evidence record identifies "
            "the ATT&CK version and technique, supported platform, owner, rule "
            "version, actual telemetry source and required fields, test data "
            "provenance, positive and benign negative results, known blind spots, "
            "and reviewer. For an independent validation claim, also preserve the "
            "evaluation run and measured outcomes; a test fixture or configured "
            "collector is insufficient.",
            "",
            "Where no reliable local observable exists, document the technique as "
            "unsupported or externally informed rather than inventing a rule. "
            "External intelligence, endpoint inventory, or a generic process "
            "event may provide context but does not by itself prove a technique "
            "occurred.",
            "",
            "## Regenerate",
            "",
            "From an environment with the backend dependencies installed, run:",
            "",
            "```sh",
            "python backend/tools/generate_technique_gap_register.py",
            "```",
            "",
            "The generator reads `backend/app/data/attack_v14_techniques.json` "
            "and calls `get_mitre_coverage()`; it intentionally does not use the "
            "separate historical/possibly version-mismatched coverage export as "
            "its authority.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    if "--stdout" in sys.argv[1:]:
        print(build_document(), end="")
        return
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(build_document(), encoding="utf-8")
    print(f"Wrote {OUTPUT}")


if __name__ == "__main__":
    main()
