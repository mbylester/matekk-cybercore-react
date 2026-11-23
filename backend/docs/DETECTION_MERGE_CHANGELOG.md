# Detection merge changelog

## 2026-11-23

- Rule 4303 / Sigma LSASS process access: bumped rule version to 2 and added
  scoped filters for endpoint-security source images and complete ART runner
  indicators. Reason: preserve sensitive LSASS coverage while avoiding wrapper
  and approved security-tool noise.
- Rule 4102 / Sigma PowerShell download-and-execute: bumped rule version to 2
  and excluded script blocks that identify the ART wrapper or Atomics path.
  Reason: prevent runner orchestration from masquerading as downloaded payload.
- Rule 4305 / Sigma scheduled task created: bumped rule version to 2, requires
  a non-empty task name, and excludes ART task-name markers. Reason: retain
  event 4698 coverage while rejecting runner-specific noise.
- Rule 5138 / Sigma registry Run key modification: bumped rule version to 2
  and added an ART details filter. Reason: prevent wrapper-specific registry
  operations from being attributed to T1547.001.
- Rule 5604 / Sigma T1033 discovery: bumped rule version to 2 and expanded
  direct owner/session discovery while excluding the complete ART wrapper
  signature. Reason: T1033 must appear only for real discovery behavior.
- Added custom Wazuh rules 100001-100005 with independent technique mapping.
  Existing stock/custom rule IDs must be checked before installation.
- Added a unified merge manifest linking existing Sigma rule IDs to custom
  Wazuh rule IDs and documenting deduplication and fallback behavior.
