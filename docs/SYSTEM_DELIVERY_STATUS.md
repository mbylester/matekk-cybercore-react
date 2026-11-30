# MATEKK CYBERCORE Delivery Status

**Project reference:** [GitHub repository, `ben10` branch](https://github.com/mbylester/matekk-cybercore-react/tree/ben10)  
**Status reviewed:** 2026-11-30 (Asia/Shanghai)  
**Repository reviewed:** local checkout on branch `ben10`, commit `e8ce4b6` (2026-11-27). The GitHub page could not be fetched in this review, so status statements are based on the supplied branch reference and the local checkout’s documentation and recorded evidence.

## Executive summary

MATEKK CYBERCORE is a working local security-console prototype with a React frontend, FastAPI backend, PostgreSQL persistence, event ingestion, alert triage, cases, ATT&CK views, and several operational and response workflows. The Docker app stack and Sysmon were confirmed running on 2026-11-30; frontend and API readiness returned HTTP 200. Fluent Bit was also responding with event and output metrics, but its retry counters were high and a second startup attempt could not open the Windows Security log. That means local telemetry collection is partly demonstrated, while complete channel coverage and timely delivery still need verification.

The project is **not yet production-ready**. The largest remaining work is independent detection validation, trustworthy endpoint identity, confirmed collector coverage, measured performance and recovery, production-grade access and deployment security, and replacing or clearly separating demo-backed screens.

## Done

These items are implemented or have recorded evidence of working in the local development environment. “Done” here does not imply production readiness.

| Area | What is done | Evidence and limit |
|---|---|---|
| Frontend foundation | React 18, Vite, MUI, charts, routes, and the core SOC console pages are implemented. | README and frontend source. Route-level browser automation is still needed to prevent runtime-only failures. |
| Backend/API foundation | FastAPI serves the application APIs; the old Express API has been removed. | README project-status table. |
| Local application startup | Docker engine and Compose app stack were running on 2026-11-30; frontend and `/api/ready` returned HTTP 200. | Point-in-time health check only; host restart and outage recovery are separate work. |
| Sysmon | Windows Sysmon64 service was running and set to Automatic on 2026-11-30. | Service state check; this does not prove every event channel is consumed. |
| Core persistence | PostgreSQL persists agents, alerts, cases, retained events, and dashboard application state. Alembic migrations are present. | Backup, restore, failover, and retention recovery are not yet proven. |
| Detection rule workflow | Rule catalog, ATT&CK mapping, deterministic matchers, correlation, validation tooling, and source-health views are implemented. | Catalog validity and fixtures do not prove independent real-world efficacy. |
| Atomic Red Team evaluation | The test log documents 111 test executions across 107 technique IDs through Batch 17. | Results: 96 PASS, 13 PARTIAL, 1 BLOCKED, 1 TIMEOUT. Execution PASS means the command ran; per-technique detection is separate. |
| End-to-end ingestion evidence | Earlier recorded tests show Fluent Bit events reaching the API; one synthetic pipeline probe created an alert, and several Atomic test windows produced persisted rule-backed alerts. | Evidence is environment- and test-specific; many tests produced no intended mapped alert. |
| Alert and case workflow | Alerts, case records, case linkage, analyst feedback, and case-scoped evidence flows are implemented. | Operational behavior under production load and identity hardening remain open. |
| Search baseline | PostgreSQL-backed event and alert search with pagination is implemented. | Bounded literal search; not production-scale validated. |
| Queue baseline | Optional Redis Streams ingestion queue, worker, retries, and dead-letter handling are implemented. | Production outage, durability, and multi-worker behavior need measured validation. |
| Local evidence object store | SeaweedFS provides a local S3-compatible evidence adapter. | Managed S3 deployment, resilience, and recovery are unverified. |
| Alerts blank-page fix | Missing MUI `Chip` import was fixed; frontend rebuilt and `/alerts` returned HTTP 200. | Current fix is verified by build and route response; add browser smoke coverage. |

## Ongoing or partially done

These capabilities exist, but remain incomplete, local-only, or not fully proven.

| Area | Current state | What remains |
|---|---|---|
| Windows Fluent Bit | An existing collector metrics endpoint returned HTTP 200 and showed Windows records and HTTP output retries. | Identify the active process and its exact config/account; verify Security, Sysmon, PowerShell Operational, and System independently; investigate retry backlog age and drain behavior. A second launch failed opening `Security`. |
| ATT&CK coverage | The 2026-11-23 register lists 296/625 with rule + named test reference + configured telemetry; 83 partial; 166 telemetry-unassessed; 80 not applicable; 0 independently validated. | Refresh counts from the current branch; resolve partials against real configured sources; assess unknowns by assets and actual event requirements. |
| Atomic testing | Batches include execution, cleanup, fixture checks, and alert observations. | Continue only reviewed, authorized tests; distinguish execution, telemetry arrival, mapped alert, and fixture status; investigate partials, blocks, and timeouts. |
| Authentication | Local Keycloak OIDC/PKCE and backend token validation/RBAC are described as integrated. | Production SSO configuration, role governance, audit hardening, secret lifecycle, and deployment review remain outstanding. |
| Database and queue | Persistence and queue mechanisms are implemented. | Backup/restore drills, failover, retention, worker restart, message-loss/replay, and delivery SLO behavior remain unverified. |
| Correlation | Sequence and deduplication logic exist. | State is process-local and lost on restart; verify worker affinity or move state to a shared durable store. |
| Threat intelligence | Local matching and enrichment surfaces exist. | Refresh is operator-triggered, some providers are manual/mocked, and rate limits are not fleet-wide. |
| Source health | Bounded event samples can describe stale, silent, degraded, and recovered sources. | Add direct collector heartbeats and validate source status under truncated samples and collector failure. |
| SOAR and response | Workflow builder, approvals, audit structures, and dry-run/safety boundaries are implemented. Alert-triggered workflow enqueueing is disabled by default. | Prove production identity/approval separation, durable execution, idempotency, rollback, and safe action behavior before enabling automation. |

## Not yet done

| Area | Missing work | Closure evidence |
|---|---|---|
| Independent detection efficacy | No reviewed per-technique or per-rule evaluation establishes precision, recall, false-positive rate, or time to detect. | Isolated tests plus representative benign baselines through normal collection; preserve raw/normalized events, rule matches, alerts, provenance, and reviewer sign-off. |
| Complete collector proof | Windows Security channel access and full source coverage remain unresolved; Linux endpoint deployment is not established. | Channel-by-channel or platform-by-platform test events verified at collector, API, storage, and alert layers. |
| Stable endpoint identity | A shared `SIEM_KEY` and client-supplied identity/provenance fields do not provide strong cryptographic endpoint attribution. | Per-agent credentials or mutual TLS bound to approved endpoint identities; spoofing, rotation, and revocation tests. |
| Performance SLOs | Sustained throughput, tail latency, memory, and alert-delivery targets have not been demonstrated under representative multi-worker load. | Repeatable load report with throughput, p50/p95/p99, worker RSS, retries, backlog age, loss, and recovery. |
| Durable cross-worker correlation | Sequence state is not shared/durable across workers and restarts. | Multi-worker, restart, late-event, duplicate, and capacity-pressure tests with documented recovery behavior. |
| Production security and deployment | The repository describes a local prototype and warns against exposure to untrusted networks; production hardening is incomplete. | TLS, secret management, least privilege, RBAC/audit review, network boundaries, rate limits, scanning, and independent security review. |
| Search scale and OpenSearch | OpenSearch is present as optional infrastructure but is not the application’s search index; PostgreSQL search is not benchmarked at scale. | Architecture decision and verified indexing/replay/reconciliation/search benchmarks if OpenSearch is adopted, or documented PostgreSQL limits. |
| Live-feed durability | SSE exists but is described as simulated/in-process. | Shared durable event stream with reconnect, replay, fanout, and backpressure evidence. |
| Replace demo-backed data | Some dashboards, maps, feeds, metrics, and integrations remain mock, seeded, or simulated. | Persistent demo/live labels, source provenance, and approved live integrations for each panel that should represent real activity. |
| Resilience and recovery | Database/object-store restore, failover, and disaster recovery targets are not demonstrated. | Restore and failover drills with measured RPO/RTO and verified access/retention controls. |
| Automated browser regression | A real route crash escaped static build checks; standard route-level browser smoke is not listed in the frontend scripts. | Automated core-route load and console-error checks, plus keyboard and responsive accessibility review. |

## Recommended order

1. Verify the active Fluent Bit process, required Windows channels, and retry backlog; prove a harmless event reaches storage.
2. Refresh ATT&CK coverage exports and prioritize techniques relevant to the actual hosts and telemetry.
3. Run controlled positive and benign-negative evaluations and record whether each test executed, arrived, matched, and alerted.
4. Bind ingestion to individual endpoint identities and harden authentication and secrets before any network exposure.
5. Measure multi-worker throughput, latency, queue recovery, correlation durability, and database/object-store restore.
6. Replace or clearly label demo-backed experiences and publish a production-readiness review before deployment outside the local lab.

## Source documents

- [GitHub `ben10` branch](https://github.com/mbylester/matekk-cybercore-react/tree/ben10)
- [Project README](../README.md)
- [Unified Security Platform Roadmap](UNIFIED_SECURITY_PLATFORM_ROADMAP.md)
- [Tools and Implementation Roadmap](TOOLS_AND_IMPLEMENTATION_ROADMAP.md)
- [Detection Capability Gap Register](detection/DETECTION_GAP_REGISTER.md)
- [MITRE ATT&CK Technique Gap Register](detection/MITRE_TECHNIQUE_GAP_REGISTER.md)
- [Atomic Red Team Test Log](ATOMIC_RED_TEAM_TEST_LOG.md)
- [System Gaps and Remediation Plan](SYSTEM_GAPS_AND_REMEDIATION.md)


**New evidence reviewed 2026-11-30:** A read-only T1082 Atomic test produced two persisted rule-5601 alerts on this host. Two incidental T1087 alerts were not credited. This is end-to-end evidence for one test, not general efficacy validation. See [Atomic Batch 18](ATOMIC_RED_TEAM_TEST_LOG.md).
