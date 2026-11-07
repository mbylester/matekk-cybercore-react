# Phase 1: Detection coverage baseline and gap analysis

**Prepared:** 2026-10-30  
**Scope:** checked-in backend rules and collector configurations as observed on
2026-10-30. This baseline does not assume that a deployed endpoint has enabled
the same channels or Sysmon policy; later approved collector changes are
roadmap implementation, not evidence of deployment or validation.

## Executive summary

The repository's original 20 deterministic rules are split between Windows rules and Linux-oriented rules. The default collector profile is Windows-focused: it reads Sysmon, Setup, Windows PowerShell, Application, and optional FIM/process JSONL files. It does **not** collect Security or System, and there is no checked-in Linux collector for auth/syslog, auditd, or FIM. A separate Windows lab profile collects selected Security, System, PowerShell Operational, and Sysmon event IDs. Consequently, most Windows rules are exercisable in the lab profile, while the Linux detections currently have rules/parsers but no configured collection path in the supplied profiles.

The existing `attack_coverage.json` and Navigator layer overstate coverage by treating rule metadata as enabled telemetry and by assigning techniques to broad signals such as sudo use and critical-file changes. The files also mix ATT&CK claims with tests and omit the distinction between a rule existing, a source being configured, and a technique being independently validated. The baseline artifacts added with this report make those distinctions explicit. Fixture tests show code behavior; they do not establish real-world precision or recall. **No technique is independently validated in this baseline.**

## Existing rule inventory

The machine-readable mapping, source assumptions, required fields, and per-rule limitations are in [phase1_coverage_baseline.json](phase1_coverage_baseline.json). It maps the 20 original rules and the two existing correlation rules. A rule is marked partial where a candidate technique has a plausible rule but required collection is absent, lab-only, or unverified. Unmapped signals remain unmapped rather than receiving a speculative ATT&CK tag.

The JSON includes an ATT&CK parent-technique/sub-technique catalog for the
mapped rules. In particular, the Office-to-script-child heuristic is not
claimed as T1204.002: process ancestry alone does not establish malicious-file
execution or user action.

### Collector reality

| Profile | Configured inputs | Main blind spots |
| --- | --- | --- |
| `collector/fluent-bit.yaml` (default) | Sysmon Operational; Setup, Windows PowerShell, Application; optional FIM/process JSONL files | No Security or System channel; no Linux source; no explicit PowerShell Operational channel; no DNS, proxy, firewall flow, email, identity-provider, or cloud audit source |
| `collector/fluent-bit-windows-lab.yaml` | Sysmon IDs 1,3,7,8,10,11,12,13,14,22; Security IDs 4624,4625,4648,4672,4688,4698,4720,4722,4732,4768,4769,1102; PowerShell Operational 4104; System 7045 | No Linux source, DNS/proxy/network flow, email, identity-provider, or cloud audit source; Sysmon and Windows audit policies still need host-side validation |

The normalizer can preserve useful structured Windows fields and can parse generic syslog-like input, but parsing capability does not mean a producer or collector is enabled. In particular, Windows lab event IDs are not part of the default Windows profile. For Sysmon events, the XML configuration on each endpoint controls which records actually exist.

### ATT&CK interpretation

- **Claimed:** a rule or heuristic has an ATT&CK association. This is not equivalent to reliable telemetry or test evidence.
- **Partial:** a rule exists, but the needed source/fields are absent from the default profile, lab-only, or not assured at the endpoint.
- **Not covered:** no defensible active detection exists for the behavior, or the current heuristic does not support a meaningful technique claim.
- **Validated:** reserved for passing tests against benign and attack behavior in a controlled, labeled evaluation. None is claimed here.

The exported [Phase 1 Navigator layer](phase1_attack_navigator_layer.json) uses yellow for partial/unvalidated claims and red for prioritized gaps. It has no green techniques. Treat it as a candidate layer for Navigator review, not an assertion that all listed rules match real attacks.

## Prioritized roadmap proposal

Ranking combines expected prevalence and impact with the present telemetry gap. “High” is a planning estimate for enterprise endpoints, not a measured value from this repository's deployment.

| Rank | Area | Prevalence | Impact | Why this comes next |
| ---: | --- | --- | --- | --- |
| 1 | Telemetry foundation: Windows Security process/logon events, PowerShell 4104, System 7045, plus Linux auth/auditd | High | High | Existing detections cannot fire reliably without their event channels. Add source-health/field-availability checks and document endpoint audit policy. |
| 2 | Initial access and identity: phishing/email, public-facing app exploitation, valid-account abuse | High | High | Current sources cannot see email delivery, web exploit outcomes, VPN/IdP sign-ins, or cloud identity events. Add integrations before claiming coverage. |
| 3 | Execution and persistence: WMI, script interpreters/LOLBins, registry/startup, cron/systemd | High | High | Several string heuristics already exist, but context and reliable source data are weak. Convert to parent/child and event-based signals, and implement the missing Linux collector. |
| 4 | Credential access: LSASS variants, SAM/NTDS, Kerberoasting, Linux credential files | Medium-high | Critical | Selected LSASS access is present; domain-controller events and process/file access telemetry are not. |
| 5 | Discovery and lateral movement: discovery bursts, SMB, PsExec, WinRM, RDP | High | High | Command invocation alone does not confirm a remote session. Correlate process and authentication/network activity by host, user, and source. |
| 6 | Command and control / exfiltration: DNS, proxy, beaconing, archive followed by upload | Medium-high | High | There is no DNS/proxy/flow feed, making these detections impossible to measure from current logs. |
| 7 | Defense evasion and impact: injection, timestomping, security-tool disablement, shadow-copy deletion, mass encryption, service stops | Medium | Critical | Requires reliable Sysmon configuration, security product state, and file/process behavior baselines. |

## Approval decision

The roadmap was approved on 2026-11-01 with these amendments:

- Promote the Windows lab profile's Security, PowerShell Operational, and
  System channels into the default collection plan.
- Include Linux auth/syslog and auditd collection in the next implementation
  phase.

The approved collection plan is now represented in the checked-in
`collector/fluent-bit.yaml` and `collector/fluent-bit-linux.yaml` profiles. This
does not assert that the sources are deployed or producing events. The baseline
above remains a snapshot of the profiles at review time. Do not mark related
techniques covered until source health and positive/negative validation pass.

Phase 2 is implemented. Phase 3 was approved and delivered as 40 experimental
rules with passing synthetic positive/negative matcher fixtures and collector
availability checks. These fixtures do not constitute attack validation;
current attack-validated ATT&CK techniques remain zero. Phase 4 was approved
and delivered with bounded sequence/first-seen correlation, persistent
incidents, entity-risk scoring, and analyst APIs. Its tests are synthetic and
do not increase the attack-validated technique count. Phase 5 was approved and
delivered with a local indicator store, operator-triggered feed adapters,
privacy-gated AbuseIPDB lookup, alert/SOAR enrichment, and expiry/cache
handling. Phase 5 software tests also do not increase the attack-validated
technique count. See `docs/phase3_rule_pack.md`,
`docs/phase4_correlation.md`, and `docs/phase5_threat_intel.md`. Phase 6 was
approved and its isolated replay/evaluation foundation is delivered in
`lab/README.md`, `lab/test_case_catalog.json`, and the `tools/` utilities.
Only fixture-level behavior has been exercised; no Atomic Red Team tests or
public labeled datasets have been run. Attack-validated ATT&CK techniques
therefore remain zero. Phase 7 was approved and delivered with production-only
operations metrics, bounded source-health checks, analyst feedback and a
review queue, reviewer-gated evaluation records, and admin-attributed rule
change audit. These controls do not turn synthetic fixtures into attack
validation; attack-validated ATT&CK techniques remain zero until an eligible
labeled run is independently reviewed and passes its configured thresholds.
See `lab/README.md` for source-health limits, role requirements, and review
procedures.

## Artifacts

- [phase1_coverage_baseline.json](phase1_coverage_baseline.json): rule-to-technique/source/field baseline and ranked gaps.
- [phase1_attack_navigator_layer.json](phase1_attack_navigator_layer.json): ATT&CK Navigator layer with partial and gap status.
