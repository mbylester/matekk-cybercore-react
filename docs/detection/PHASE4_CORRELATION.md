# Phase 4 — Correlation and incident grouping

## Correlation behavior

The detection path supports three correlation forms:

- Sigma threshold/frequency rules use their configured grouping field, count,
  and time window.
- Built-in Linux SSH failure correlation groups five failures from one source
  IP within 60 seconds. Windows logon correlation groups failures by host, IP,
  user, and logon type, then fires on a success within 300 seconds.
- The custom correlation DSL in `backend/app/rules/correlation_rules.yml`
  supports ordered rule-match sequences and first-seen fields. Rule `9201`
  joins rules `4101`, `4102`, and `4305` on a host within 600 seconds. Rule
  `9202` flags the first selected-rule match for an image on a host; it is not
  a claim of first-ever process telemetry.

Custom sequence matching tolerates events arriving up to 120 seconds behind
the host watermark. Events older than that are ignored by sequence state.
Sequences are limited to a 24-hour configured window. A late event is inserted
in timestamp order and can complete a sequence if its stages remain inside
the window. Sequence evidence records stage rule IDs, event IDs, timestamps,
and bounded event context.

## State and limits

All in-process correlation state is bounded:

| State | Per-process limit |
| --- | ---: |
| Custom sequence host/synthetic partitions | 5,000 |
| Sequence observations per partition | 100 |
| First-seen host/field keys | 50,000 |
| Recent emitted sequence signatures | 25,000 |
| Built-in correlation keys | 5,000 |
| Built-in timestamps per key | 100 |

Capacity pressure evicts least-recently-used host/key state. Sequence
deduplication is held in the bounded emitted-signature cache; a signature
evicted from that cache can be emitted again if the same events are replayed.
Synthetic observations use separate state partitions from operational
observations.

Correlation state is process-local. Events for a host must be routed
consistently to the same worker for sequence and first-seen state to span
events. The current implementation does not share state across workers or
persist partial sequences across restarts. Deployments without host affinity
should not treat cross-worker correlation as complete.

## Incident grouping and risk

Alerts for the same host and synthetic status are grouped when they fall
within a rolling 10-minute incident window. The query accepts up to 120 seconds
of future-dated neighboring alerts to accommodate late arrival. Alert
fingerprints prevent duplicate persisted alerts from inflating incident
counts, timelines, or entity risk. Incident timelines are ordered by event
time, capped at 200 entries, and deduplication fingerprints are capped at
2,000 per incident.

Incident responses include the alert summaries, chronological timeline,
unique ATT&CK techniques, and a `mitre_chain` derived from the bundled
Enterprise ATT&CK v14.1 technique metadata. Each chain entry identifies the
alert, timestamp, technique, and associated tactic IDs. Unknown technique
metadata remains visible as a technique with no inferred tactics.

Risk is tracked independently for host, user, and source IP. Each nonduplicate
alert contributes twice its rule level, bounded to 1–30 points; accumulated
risk is capped at 100 and decays with a six-hour half-life. Risk-state rows
expire after 30 days, with a 100,000-row cap. Synthetic risk is separate and
excluded from incident and risk endpoints by default.

These are functional/unit-test limits, not measured EPS, latency, memory, or
cross-worker guarantees. Validate deployment throughput and worker affinity
with representative load before production rollout.

## Validation

`backend/tests/test_correlation_engine.py` covers ordered and late sequences,
stale-event rejection, synthetic isolation, rule disablement, tuned windows,
first-seen behavior, and state caps. Detection/database tests exercise
end-to-end correlation, incident deduplication, ATT&CK timeline serialization,
and risk decay.

Run the focused checks from `backend`:

```powershell
python -m pytest -p no:cacheprovider tests/test_correlation_engine.py tests/test_detections.py tests/test_database.py
```
