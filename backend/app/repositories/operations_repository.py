"""Persistence and bounded operational queries for detection quality workflows."""
from datetime import datetime, timedelta, timezone
import math
from typing import Any

from sqlalchemy import func, or_, select

from ..models.database_models import (
    Agent,
    DetectionAlert,
    DetectionEvaluationRun,
    DetectionFeedback,
    IngestedEvent,
    MitreCoverageOverride,
)
from . import database


def _actor_name(actor: dict[str, Any]) -> str:
    return str(actor.get("preferred_username") or actor.get("name") or actor["sub"])


def _serialize_feedback(record: DetectionFeedback) -> dict[str, Any]:
    return {
        "id": record.id,
        "alert_id": record.alert_id,
        "rule_id": record.rule_id,
        "verdict": record.verdict,
        "reason": record.reason,
        "review_status": record.review_status,
        "review_note": record.review_note,
        "actor_username": record.actor_username,
        "reviewed_by_username": record.reviewed_by_username,
        "created_at": record.created_at.isoformat(),
        "updated_at": record.updated_at.isoformat(),
        "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
    }


def submit_feedback(
    alert_id: int,
    verdict: str,
    reason: str,
    actor: dict[str, Any],
) -> dict[str, Any] | None:
    username = _actor_name(actor)
    with database.SessionLocal() as session:
        alert = session.get(DetectionAlert, alert_id)
        if alert is None:
            return None
        if alert.synthetic:
            raise ValueError("operational feedback cannot be submitted for synthetic alerts")
        record = session.scalar(
            select(DetectionFeedback)
            .where(DetectionFeedback.alert_id == alert_id)
            .with_for_update()
        )
        previous = (
            {"verdict": record.verdict, "reason": record.reason}
            if record is not None
            else None
        )
        if record is None:
            record = DetectionFeedback(
                alert_id=alert.id,
                rule_id=alert.rule_id,
                verdict=verdict,
                reason=reason,
                actor_sub=str(actor["sub"]),
                actor_username=username,
            )
            session.add(record)
        else:
            record.rule_id = alert.rule_id
            record.verdict = verdict
            record.reason = reason
            record.review_status = "pending"
            record.review_note = None
            record.reviewed_by_sub = None
            record.reviewed_by_username = None
            record.reviewed_at = None
            record.actor_sub = str(actor["sub"])
            record.actor_username = username
        session.flush()
        database._record_audit(
            session,
            "alert",
            str(alert.id),
            "analyst_feedback_submitted",
            actor,
            {
                "feedback_id": record.id,
                "rule_id": alert.rule_id,
                "previous": previous,
                "verdict": verdict,
                "reason": reason,
            },
        )
        session.commit()
        session.refresh(record)
        return _serialize_feedback(record)


def get_feedback_for_alert(alert_id: int) -> dict[str, Any] | None:
    with database.SessionLocal() as session:
        record = session.scalar(
            select(DetectionFeedback).where(DetectionFeedback.alert_id == alert_id)
        )
        return _serialize_feedback(record) if record is not None else None


def _serialize_coverage_override(record: MitreCoverageOverride) -> dict[str, Any]:
    return {
        "technique_id": record.technique_id,
        "alert_id": record.alert_id,
        "rule_id": record.rule_id,
        "reason": record.reason,
        "actor_username": record.actor_username,
        "created_at": record.created_at.isoformat(),
        "updated_at": record.updated_at.isoformat(),
    }


def get_coverage_alert_candidates(
    rule_ids: list[int], limit: int = 50
) -> list[dict[str, Any]]:
    if not rule_ids:
        return []
    with database.SessionLocal() as session:
        rows = session.execute(
            select(DetectionAlert, DetectionFeedback.verdict)
            .outerjoin(
                DetectionFeedback,
                DetectionFeedback.alert_id == DetectionAlert.id,
            )
            .where(
                DetectionAlert.rule_id.in_(rule_ids),
                DetectionAlert.synthetic.is_(False),
                or_(
                    DetectionFeedback.id.is_(None),
                    DetectionFeedback.verdict == "true_positive",
                ),
                or_(
                    DetectionFeedback.id.is_(None),
                    DetectionFeedback.rule_id == DetectionAlert.rule_id,
                ),
            )
            .order_by(DetectionAlert.ts.desc(), DetectionAlert.id.desc())
            .limit(limit)
        ).all()
        return [
            {
                "id": alert.id,
                "rule_id": alert.rule_id,
                "timestamp": alert.ts.isoformat(),
                "description": alert.description,
                "hostname": alert.hostname,
                "feedback_verdict": verdict,
            }
            for alert, verdict in rows
        ]


def set_manual_coverage_override(
    technique_id: str,
    alert_id: int,
    reason: str,
    mapped_rule_ids: list[int],
    actor: dict[str, Any],
    confirm_true_positive: bool = False,
) -> dict[str, Any] | None:
    username = _actor_name(actor)
    valid_rule_ids = set(mapped_rule_ids)
    with database.SessionLocal() as session:
        alert = session.get(DetectionAlert, alert_id)
        if alert is None:
            return None
        if alert.synthetic:
            raise ValueError("manual coverage requires a real, non-synthetic alert")
        if alert.rule_id not in valid_rule_ids:
            if alert.mitre_technique:
                raise ValueError(
                    f"alert #{alert.id} uses rule #{alert.rule_id}, mapped to "
                    f"{alert.mitre_technique}, not {technique_id}; use "
                    f"{alert.mitre_technique} or an alert from a rule mapped to "
                    f"{technique_id}"
                )
            raise ValueError(
                f"rule #{alert.rule_id} is not mapped to {technique_id}; choose "
                "an alert from one of this technique's mapped rules"
            )
        feedback = session.scalar(
            select(DetectionFeedback).where(DetectionFeedback.alert_id == alert_id)
        )
        if feedback is not None and feedback.rule_id != alert.rule_id:
            raise ValueError("alert feedback does not match the detected rule")
        if feedback is not None and feedback.verdict == "false_positive":
            raise ValueError(
                "alert is marked false positive; update its feedback before covering"
            )
        if feedback is None:
            if not confirm_true_positive:
                raise ValueError(
                    "confirm that this unreviewed alert is a true positive"
                )
            feedback = DetectionFeedback(
                alert_id=alert.id,
                rule_id=alert.rule_id,
                verdict="true_positive",
                reason=reason,
                actor_sub=str(actor["sub"]),
                actor_username=username,
            )
            session.add(feedback)
            session.flush()
            database._record_audit(
                session,
                "alert",
                str(alert.id),
                "analyst_feedback_submitted",
                actor,
                {
                    "feedback_id": feedback.id,
                    "rule_id": alert.rule_id,
                    "previous": None,
                    "verdict": "true_positive",
                    "reason": reason,
                },
            )

        record = session.get(MitreCoverageOverride, technique_id)
        if record is None:
            record = MitreCoverageOverride(
                technique_id=technique_id,
                alert_id=alert.id,
                rule_id=alert.rule_id,
                reason=reason,
                actor_sub=str(actor["sub"]),
                actor_username=username,
            )
            session.add(record)
        else:
            record.alert_id = alert.id
            record.rule_id = alert.rule_id
            record.reason = reason
            record.actor_sub = str(actor["sub"])
            record.actor_username = username
        session.flush()
        database._record_audit(
            session,
            "mitre_technique",
            technique_id,
            "manual_coverage_override_set",
            actor,
            {"alert_id": alert.id, "rule_id": alert.rule_id, "reason": reason},
        )
        session.commit()
        session.refresh(record)
        return _serialize_coverage_override(record)


def get_manual_coverage_overrides() -> dict[str, dict[str, Any]]:
    with database.SessionLocal() as session:
        rows = session.execute(
            select(MitreCoverageOverride, DetectionAlert, DetectionFeedback)
            .join(
                DetectionAlert,
                DetectionAlert.id == MitreCoverageOverride.alert_id,
            )
            .join(
                DetectionFeedback,
                DetectionFeedback.alert_id == MitreCoverageOverride.alert_id,
            )
            .where(
                DetectionAlert.synthetic.is_(False),
                DetectionFeedback.verdict == "true_positive",
                DetectionAlert.rule_id == MitreCoverageOverride.rule_id,
                DetectionFeedback.rule_id == MitreCoverageOverride.rule_id,
            )
        ).all()
        return {
            record.technique_id: _serialize_coverage_override(record)
            for record, _alert, _feedback in rows
        }


def review_feedback(
    feedback_id: int,
    review_note: str,
    actor: dict[str, Any],
) -> dict[str, Any] | None:
    username = _actor_name(actor)
    with database.SessionLocal() as session:
        record = session.scalar(
            select(DetectionFeedback)
            .where(DetectionFeedback.id == feedback_id)
            .with_for_update()
        )
        if record is None:
            return None
        record.review_status = "reviewed"
        record.review_note = review_note
        record.reviewed_by_sub = str(actor["sub"])
        record.reviewed_by_username = username
        record.reviewed_at = datetime.now(timezone.utc)
        session.flush()
        database._record_audit(
            session,
            "detection_feedback",
            str(record.id),
            "tuning_feedback_reviewed",
            actor,
            {
                "alert_id": record.alert_id,
                "rule_id": record.rule_id,
                "verdict": record.verdict,
                "review_note": review_note,
            },
        )
        session.commit()
        session.refresh(record)
        return _serialize_feedback(record)


def get_feedback_snapshot(
    *,
    limit: int = 100,
    since: datetime | None = None,
) -> dict[str, Any]:
    cutoff = since or datetime.now(timezone.utc) - timedelta(days=30)
    with database.SessionLocal() as session:
        counts = session.execute(
            select(DetectionFeedback.verdict, func.count())
            .join(DetectionAlert, DetectionAlert.id == DetectionFeedback.alert_id)
            .where(
                DetectionFeedback.created_at >= cutoff,
                DetectionAlert.synthetic.is_(False),
            )
            .group_by(DetectionFeedback.verdict)
        ).all()
        pending_by_rule = session.execute(
            select(DetectionFeedback.rule_id, func.count())
            .join(DetectionAlert, DetectionAlert.id == DetectionFeedback.alert_id)
            .where(
                DetectionFeedback.review_status == "pending",
                DetectionFeedback.verdict == "false_positive",
                DetectionFeedback.created_at >= cutoff,
                DetectionAlert.synthetic.is_(False),
            )
            .group_by(DetectionFeedback.rule_id)
        ).all()
        false_positives_by_rule = session.execute(
            select(DetectionFeedback.rule_id, func.count())
            .join(DetectionAlert, DetectionAlert.id == DetectionFeedback.alert_id)
            .where(
                DetectionFeedback.verdict == "false_positive",
                DetectionFeedback.created_at >= cutoff,
                DetectionAlert.synthetic.is_(False),
            )
            .group_by(DetectionFeedback.rule_id)
        ).all()
        queue = session.scalars(
            select(DetectionFeedback)
            .join(DetectionAlert, DetectionAlert.id == DetectionFeedback.alert_id)
            .where(
                DetectionFeedback.review_status == "pending",
                DetectionFeedback.verdict == "false_positive",
                DetectionFeedback.created_at >= cutoff,
                DetectionAlert.synthetic.is_(False),
            )
            .order_by(DetectionFeedback.created_at.desc())
            .limit(max(1, min(limit, 200)))
        ).all()
    return {
        "counts_by_verdict": {verdict: count for verdict, count in counts},
        "pending_false_positive_counts_by_rule": {
            int(rule_id): int(count) for rule_id, count in pending_by_rule
        },
        "pending_false_positive_total": sum(int(count) for _, count in pending_by_rule),
        "false_positive_counts_by_rule": {
            int(rule_id): int(count) for rule_id, count in false_positives_by_rule
        },
        "tuning_queue": [_serialize_feedback(item) for item in queue],
    }


def create_evaluation_run(
    *,
    run_name: str,
    dataset_name: str,
    dataset_kind: str,
    report: dict[str, Any],
    positive_test_ids: list[str],
    negative_test_ids: list[str],
    actor: dict[str, Any],
) -> dict[str, Any]:
    username = _actor_name(actor)
    with database.SessionLocal() as session:
        record = DetectionEvaluationRun(
            run_name=run_name,
            dataset_name=dataset_name,
            dataset_kind=dataset_kind,
            report=report,
            positive_test_ids=positive_test_ids,
            negative_test_ids=negative_test_ids,
            submitted_by_sub=str(actor["sub"]),
            submitted_by_username=username,
        )
        session.add(record)
        session.flush()
        database._record_audit(
            session,
            "detection_evaluation",
            str(record.id),
            "evaluation_run_submitted",
            actor,
            {
                "run_name": run_name,
                "dataset_name": dataset_name,
                "dataset_kind": dataset_kind,
                "positive_test_count": len(positive_test_ids),
                "negative_test_count": len(negative_test_ids),
            },
        )
        session.commit()
        session.refresh(record)
        return _serialize_evaluation_run(record, include_report=True)


def verify_evaluation_run(
    run_id: int,
    technique_ids: list[str],
    *,
    minimum_precision: float,
    minimum_recall: float,
    minimum_samples: int,
    reason: str,
    actor: dict[str, Any],
) -> dict[str, Any] | None:
    username = _actor_name(actor)
    with database.SessionLocal() as session:
        record = session.scalar(
            select(DetectionEvaluationRun)
            .where(DetectionEvaluationRun.id == run_id)
            .with_for_update()
        )
        if record is None:
            return None
        if record.dataset_kind not in {"atomic_lab", "public_labeled", "mixed_labeled"}:
            raise ValueError(
                "only attack-capable lab or labeled-dataset runs can validate techniques"
            )
        if not record.positive_test_ids or not record.negative_test_ids:
            raise ValueError("positive and negative test identifiers are required")
        report = record.report
        if not isinstance(report, dict) or report.get("validation_status") != "metrics_available":
            raise ValueError("evaluation report does not meet its labeled-sample minimum")
        attack_count = report.get("labeled_attack_events")
        if type(attack_count) is not int or attack_count < minimum_samples:
            raise ValueError("evaluation report has too few labeled attack events")
        benign_count = report.get("labeled_benign_events")
        if type(benign_count) is not int or benign_count < minimum_samples:
            raise ValueError("evaluation report has too few labeled benign events")
        per_technique = report.get("per_technique")
        if not isinstance(per_technique, dict):
            raise ValueError("evaluation report has no per-technique metrics")
        for technique_id in technique_ids:
            metrics = per_technique.get(technique_id)
            if not isinstance(metrics, dict):
                raise ValueError(f"{technique_id} is absent from the evaluation report")
            attempted = metrics.get("attempted")
            if (
                metrics.get("sample_thresholds_met") is not True
                or type(attempted) is not int
                or attempted < minimum_samples
            ):
                raise ValueError(f"{technique_id} has too few attempted positive events")
            precision = metrics.get("precision")
            recall = metrics.get("recall")
            if (
                not isinstance(precision, (int, float))
                or isinstance(precision, bool)
                or not math.isfinite(precision)
                or not 0 <= precision <= 1
                or not isinstance(recall, (int, float))
                or isinstance(recall, bool)
                or not math.isfinite(recall)
                or not 0 <= recall <= 1
                or precision < minimum_precision
                or recall < minimum_recall
            ):
                raise ValueError(
                    f"{technique_id} does not meet the precision/recall thresholds"
                )
        record.verified_techniques = sorted(
            set(record.verified_techniques or []) | set(technique_ids)
        )
        record.verification_reason = reason
        record.verified_by_sub = str(actor["sub"])
        record.verified_by_username = username
        record.verified_at = datetime.now(timezone.utc)
        session.flush()
        database._record_audit(
            session,
            "detection_evaluation",
            str(record.id),
            "evaluation_techniques_verified",
            actor,
            {
                "technique_ids": sorted(set(technique_ids)),
                "minimum_precision": minimum_precision,
                "minimum_recall": minimum_recall,
                "minimum_samples": minimum_samples,
                "reason": reason,
            },
        )
        session.commit()
        session.refresh(record)
        return _serialize_evaluation_run(record, include_report=True)


def _serialize_evaluation_run(
    record: DetectionEvaluationRun,
    *,
    include_report: bool = False,
) -> dict[str, Any]:
    result = {
        "id": record.id,
        "run_name": record.run_name,
        "dataset_name": record.dataset_name,
        "dataset_kind": record.dataset_kind,
        "verified_techniques": record.verified_techniques or [],
        "verification_reason": record.verification_reason,
        "positive_test_ids": record.positive_test_ids or [],
        "negative_test_ids": record.negative_test_ids or [],
        "submitted_by_username": record.submitted_by_username,
        "verified_by_username": record.verified_by_username,
        "created_at": record.created_at.isoformat(),
        "verified_at": record.verified_at.isoformat() if record.verified_at else None,
    }
    if include_report:
        result["report"] = record.report
    return result


def list_evaluation_runs(limit: int = 20) -> list[dict[str, Any]]:
    with database.SessionLocal() as session:
        records = session.scalars(
            select(DetectionEvaluationRun)
            .order_by(DetectionEvaluationRun.created_at.desc())
            .limit(max(1, min(limit, 100)))
        ).all()
    return [_serialize_evaluation_run(record) for record in records]


def get_evaluation_run(run_id: int) -> dict[str, Any] | None:
    with database.SessionLocal() as session:
        record = session.get(DetectionEvaluationRun, run_id)
        return (
            _serialize_evaluation_run(record, include_report=True)
            if record is not None
            else None
        )


def get_verified_techniques() -> dict[str, dict[str, Any]]:
    with database.SessionLocal() as session:
        records = session.scalars(
            select(DetectionEvaluationRun)
            .where(DetectionEvaluationRun.verified_at.is_not(None))
            .order_by(DetectionEvaluationRun.verified_at.desc())
            .limit(1000)
        ).all()
    verified = {}
    for record in records:
        for technique_id in record.verified_techniques or []:
            verified.setdefault(
                technique_id,
                {
                    "run_id": record.id,
                    "dataset_name": record.dataset_name,
                    "verified_by": record.verified_by_username,
                    "verified_at": record.verified_at.isoformat(),
                    "reason": record.verification_reason,
                },
            )
    return verified


def get_alert_activity(since: datetime) -> dict[str, Any]:
    with database.SessionLocal() as session:
        rows = session.execute(
            select(DetectionAlert.rule_id, DetectionAlert.level, func.count())
            .where(
                DetectionAlert.ts >= since,
                DetectionAlert.synthetic.is_(False),
            )
            .group_by(DetectionAlert.rule_id, DetectionAlert.level)
        ).all()
    counts_by_rule: dict[int, int] = {}
    counts_by_severity = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for rule_id, level, count in rows:
        counts_by_rule[int(rule_id)] = counts_by_rule.get(int(rule_id), 0) + int(count)
        severity = (
            "critical" if level >= 12 else
            "high" if level >= 8 else
            "medium" if level >= 5 else
            "low"
        )
        counts_by_severity[severity] += int(count)
    return {
        "counts_by_rule": counts_by_rule,
        "counts_by_severity": counts_by_severity,
        "total": sum(counts_by_severity.values()),
    }


def get_source_health_events(
    since: datetime,
    *,
    limit: int = 10_000,
) -> tuple[list[dict[str, Any]], int]:
    with database.SessionLocal() as session:
        total = session.scalar(
            select(func.count(IngestedEvent.id)).where(
                IngestedEvent.received_at >= since,
                IngestedEvent.normalized_event["synthetic"].as_boolean().is_not(True),
            )
        ) or 0
        rows = session.execute(
            select(
                IngestedEvent.received_at,
                IngestedEvent.source_type,
                IngestedEvent.hostname,
                IngestedEvent.normalized_event,
            )
            .where(
                IngestedEvent.received_at >= since,
                IngestedEvent.normalized_event["synthetic"].as_boolean().is_not(True),
            )
            .order_by(IngestedEvent.received_at.desc(), IngestedEvent.id.desc())
            .limit(limit)
        ).all()
    events = []
    for received_at, source_type, hostname, normalized_event in rows:
        event = normalized_event or {}
        if event.get("synthetic"):
            continue
        events.append({
            "received_at": received_at,
            "source_type": source_type,
            "hostname": hostname,
            "event": event,
        })
    return events, int(total)


def get_evaluation_activity() -> dict[str, Any] | None:
    with database.SessionLocal() as session:
        record = session.scalar(
            select(DetectionEvaluationRun)
            .order_by(DetectionEvaluationRun.created_at.desc())
            .limit(1)
        )
        if record is None:
            return None
        report = record.report or {}
        return {
            "run_id": record.id,
            "run_name": record.run_name,
            "dataset_name": record.dataset_name,
            "dataset_kind": record.dataset_kind,
            "validation_status": report.get("validation_status"),
            "mean_time_to_detect_seconds": report.get("mean_time_to_detect_seconds"),
            "labeled_attack_events": report.get("labeled_attack_events", 0),
            "labeled_benign_events": report.get("labeled_benign_events", 0),
            "verified_techniques": record.verified_techniques or [],
            "submitted_by": record.submitted_by_username,
            "verified_by": record.verified_by_username,
            "created_at": record.created_at.isoformat(),
            "verified_at": record.verified_at.isoformat() if record.verified_at else None,
        }


def get_agent_heartbeats() -> list[dict[str, Any]]:
    with database.SessionLocal() as session:
        agents = session.scalars(select(Agent).order_by(Agent.hostname)).all()
    return [
        {
            "agent_id": agent.agent_id,
            "hostname": agent.hostname,
            "last_seen": agent.last_seen.isoformat(),
        }
        for agent in agents
    ]
