"""Persistence and bounded operational queries for detection quality workflows."""
from datetime import datetime, timedelta, timezone
import math
from typing import Any

from sqlalchemy import and_, delete, func, literal_column, select, union
from sqlalchemy.orm import selectinload

from ..models.database_models import (
    Agent,
    AuditLog,
    CaseDetectionActionBaseline,
    CaseDetectionFeedback,
    CaseDetectionFeedbackAction,
    DetectionAlert,
    DetectionEvaluationRun,
    DetectionFeedback,
    DetectionSourceHealthEvent,
    DetectionSourceHealthState,
    IngestedEvent,
)
from . import database

MAX_ACTION_PRECISION_RECALL_DROP = 0.05
MAX_ACTION_FALSE_POSITIVE_RATE_INCREASE = 0.02
ACTION_REGRESSION_FLOAT_TOLERANCE = 1e-9


class DetectionActionRegressionBlocked(ValueError):
    pass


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


def _serialize_case_detection_feedback(record: CaseDetectionFeedback) -> dict[str, Any]:
    action = record.action
    baseline = action.baseline if action else None
    return {
        "id": record.id,
        "case_id": record.case_id,
        "case_identifier": f"C-{record.case_id:03d}",
        "case_title": record.case_title,
        "closed_at": record.closed_at.isoformat(),
        "outcome": record.outcome,
        "root_cause": record.root_cause,
        "impact": record.impact,
        "resolution": record.resolution,
        "lessons_learned": record.lessons_learned,
        "alert_ids": record.alert_ids or [],
        "rule_ids": record.rule_ids or [],
        "technique_ids": record.technique_ids or [],
        "unmapped_alert_ids": record.unmapped_alert_ids or [],
        "review_status": record.review_status,
        "review_note": record.review_note,
        "submitted_by_username": record.submitted_by_username,
        "reviewed_by_username": record.reviewed_by_username,
        "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
        "created_at": record.created_at.isoformat(),
        "disposition": action.disposition if action else None,
        "action_status": action.action_status if action else None,
        "action_owner_sub": action.action_owner_sub if action else None,
        "action_owner_username": action.action_owner_username if action else None,
        "action_due_at": action.action_due_at.isoformat() if action and action.action_due_at else None,
        "baseline_run_id": baseline.validation_run_id if baseline else None,
        "baseline_selected_at": baseline.selected_at.isoformat() if baseline else None,
        "regression_baseline_run_id": (
            action.regression_baseline_run_id if action else None
        ),
        "regression_validation_run_id": (
            action.regression_validation_run_id if action else None
        ),
        "regression_details": action.regression_details if action else None,
        "validation_run_id": action.validation_run_id if action else None,
        "completion_note": action.completion_note if action else None,
        "completed_by_username": action.completed_by_username if action else None,
        "completed_at": action.completed_at.isoformat() if action and action.completed_at else None,
    }


def _utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _metric_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _action_metric_deltas(
    baseline: DetectionEvaluationRun,
    follow_up: DetectionEvaluationRun,
    *,
    rule_ids: list[Any],
    technique_ids: list[Any],
) -> list[dict[str, Any]]:
    comparisons: list[dict[str, Any]] = []
    sections = (
        ("rule", "per_rule", rule_ids, ("precision", "recall", "detection_rate")),
        (
            "technique",
            "per_technique",
            technique_ids,
            ("precision", "recall", "detection_rate"),
        ),
    )
    for dimension, section, identifiers, metric_names in sections:
        baseline_metrics = (baseline.report or {}).get(section, {})
        follow_up_metrics = (follow_up.report or {}).get(section, {})
        if not isinstance(baseline_metrics, dict) or not isinstance(follow_up_metrics, dict):
            continue
        for identifier in sorted({str(value) for value in identifiers}):
            before = baseline_metrics.get(identifier)
            after = follow_up_metrics.get(identifier)
            if not isinstance(before, dict) or not isinstance(after, dict):
                continue
            metrics = {}
            for name in metric_names:
                before_value = _metric_number(before.get(name))
                after_value = _metric_number(after.get(name))
                if before_value is not None and after_value is not None:
                    metrics[name] = {
                        "before": before_value,
                        "after": after_value,
                        "delta": after_value - before_value,
                    }
            if metrics:
                comparisons.append({
                    "dimension": dimension,
                    "identifier": identifier,
                    "baseline_sample_thresholds_met": before.get("sample_thresholds_met"),
                    "follow_up_sample_thresholds_met": after.get("sample_thresholds_met"),
                    "metrics": metrics,
                })

    baseline_report = baseline.report or {}
    follow_up_report = follow_up.report or {}
    metrics = {}
    for name in ("precision", "recall", "false_positive_rate"):
        before_value = _metric_number(baseline_report.get(name))
        after_value = _metric_number(follow_up_report.get(name))
        if before_value is not None and after_value is not None:
            metrics[name] = {
                "before": before_value,
                "after": after_value,
                "delta": after_value - before_value,
            }
    if metrics:
        comparisons.append({
            "dimension": "overall",
            "identifier": "overall",
            "baseline_sample_thresholds_met": (
                baseline_report.get("validation_status") == "metrics_available"
            ),
            "follow_up_sample_thresholds_met": (
                follow_up_report.get("validation_status") == "metrics_available"
            ),
            "metrics": metrics,
        })
    return comparisons


def _action_regressions(comparisons: list[dict[str, Any]]) -> list[dict[str, Any]]:
    regressions = []
    evaluated = False
    for comparison in comparisons:
        if (
            comparison.get("baseline_sample_thresholds_met") is not True
            or comparison.get("follow_up_sample_thresholds_met") is not True
        ):
            continue
        metrics = comparison.get("metrics") or {}
        for name in ("precision", "recall"):
            values = metrics.get(name)
            if not isinstance(values, dict):
                continue
            evaluated = True
            if values["delta"] < (
                -MAX_ACTION_PRECISION_RECALL_DROP - ACTION_REGRESSION_FLOAT_TOLERANCE
            ):
                regressions.append({
                    "dimension": comparison["dimension"],
                    "identifier": comparison["identifier"],
                    "metric": name,
                    "baseline": values["before"],
                    "follow_up": values["after"],
                    "change_percentage_points": values["delta"] * 100,
                    "limit_percentage_points": MAX_ACTION_PRECISION_RECALL_DROP * 100,
                })
        values = metrics.get("false_positive_rate")
        if isinstance(values, dict):
            evaluated = True
            if values["delta"] > (
                MAX_ACTION_FALSE_POSITIVE_RATE_INCREASE + ACTION_REGRESSION_FLOAT_TOLERANCE
            ):
                regressions.append({
                    "dimension": comparison["dimension"],
                    "identifier": comparison["identifier"],
                    "metric": "false_positive_rate",
                    "baseline": values["before"],
                    "follow_up": values["after"],
                    "change_percentage_points": values["delta"] * 100,
                    "limit_percentage_points": (
                        MAX_ACTION_FALSE_POSITIVE_RATE_INCREASE * 100
                    ),
                })
    if not evaluated:
        regressions.append({
            "dimension": "evaluation",
            "identifier": "sample_thresholds",
            "metric": "unavailable",
            "reason": "No matched metric comparison met sample thresholds in both runs.",
        })
    return regressions


def _regression_gate_message(regressions: list[dict[str, Any]]) -> str:
    measurable = [
        item for item in regressions
        if item.get("metric") != "unavailable"
    ]
    if not measurable:
        return (
            "Detection regression gate could not assess matched metrics because sample "
            "thresholds were not met. An administrator may override with a documented reason."
        )
    details = "; ".join(
        f"{item['dimension']} {item['identifier']} {item['metric']} changed "
        f"{item['change_percentage_points']:+.1f} pp "
        f"(limit {item['limit_percentage_points']:.1f} pp)"
        for item in measurable
    )
    return (
        f"Detection regression gate blocked completion: {details}. "
        "An administrator may override with a documented reason."
    )


def _set_action_baseline(
    action: CaseDetectionFeedbackAction,
    baseline_run: DetectionEvaluationRun,
    actor: dict[str, Any],
    username: str,
) -> None:
    if action.baseline is None:
        action.baseline = CaseDetectionActionBaseline(
            validation_run_id=baseline_run.id,
            selected_by_sub=str(actor["sub"]),
            selected_by_username=username,
        )
    else:
        action.baseline.validation_run_id = baseline_run.id
        action.baseline.selected_by_sub = str(actor["sub"])
        action.baseline.selected_by_username = username
        action.baseline.selected_at = datetime.now(timezone.utc)


def _target_metric_coverage(
    report: dict[str, Any],
    *,
    rule_ids: list[Any],
    technique_ids: list[Any],
) -> dict[str, Any] | None:
    targets = [
        (section, str(identifier))
        for section, identifiers in (
            ("per_rule", rule_ids),
            ("per_technique", technique_ids),
        )
        for identifier in {str(value) for value in identifiers}
    ]
    if not targets:
        return None
    qualified = 0
    for section, identifier in targets:
        section_metrics = report.get(section)
        if not isinstance(section_metrics, dict):
            continue
        target_metrics = section_metrics.get(identifier)
        if (
            isinstance(target_metrics, dict)
            and target_metrics.get("sample_thresholds_met") is True
        ):
            qualified += 1
    return {
        "qualified_targets": qualified,
        "target_count": len(targets),
        "percentage": qualified / len(targets),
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


def _serialize_tool_attribution_report(entry: AuditLog) -> dict[str, Any] | None:
    payload = entry.payload or {}
    reported_tool = str(payload.get("reported_tool") or "").strip()
    if not reported_tool:
        return None
    return {
        "reported_tool": reported_tool,
        "source": "user_reported",
        "confidence": "unverified",
        "reported_by": entry.actor_username or entry.user,
        "reported_at": entry.timestamp.isoformat(),
    }


def get_reported_tool_attributions(
    alert_ids: list[int | str],
) -> dict[str, dict[str, Any]]:
    entity_ids = {str(alert_id) for alert_id in alert_ids}
    if not entity_ids:
        return {}

    stmt = (
        select(AuditLog)
        .where(
            AuditLog.entity_type == "alert",
            AuditLog.entity_id.in_(entity_ids),
            AuditLog.action == "analyst_tool_attribution_reported",
        )
        .order_by(AuditLog.id.desc())
    )
    reports: dict[str, dict[str, Any]] = {}
    with database.SessionLocal() as session:
        for entry in session.scalars(stmt):
            if entry.entity_id in reports:
                continue
            report = _serialize_tool_attribution_report(entry)
            if report:
                reports[entry.entity_id] = report
    return reports


def report_tool_attribution(
    alert_id: int,
    reported_tool: str,
    actor: dict[str, Any],
) -> dict[str, Any] | None:
    with database.SessionLocal() as session:
        alert = session.get(DetectionAlert, alert_id)
        if alert is None:
            return None
        if alert.synthetic:
            raise ValueError("tool attribution reports cannot be submitted for synthetic alerts")

        database._record_audit(
            session,
            "alert",
            str(alert.id),
            "analyst_tool_attribution_reported",
            actor,
            {"reported_tool": reported_tool},
        )
        session.commit()

    return get_reported_tool_attributions([alert_id]).get(str(alert_id))


def get_feedback_for_alert(alert_id: int) -> dict[str, Any] | None:
    with database.SessionLocal() as session:
        record = session.scalar(
            select(DetectionFeedback).where(DetectionFeedback.alert_id == alert_id)
        )
        return _serialize_feedback(record) if record is not None else None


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


def review_case_detection_feedback(
    feedback_id: int,
    *,
    disposition: str,
    review_note: str,
    action_owner_sub: str | None,
    action_due_at: datetime | None,
    actor: dict[str, Any],
) -> dict[str, Any] | None:
    username = _actor_name(actor)
    with database.SessionLocal() as session:
        record = session.scalar(
            select(CaseDetectionFeedback)
            .options(selectinload(CaseDetectionFeedback.action))
            .where(CaseDetectionFeedback.id == feedback_id)
            .with_for_update()
        )
        if record is None:
            return None
        if record.review_status != "pending" or record.action is not None:
            raise ValueError("case feedback has already been dispositioned")
        creates_action = disposition not in {"no_action", "duplicate"}
        owner_sub = None
        owner_username = None
        if creates_action:
            owner_username, owner_sub = database.resolve_case_assignment(
                actor,
                assignment_type="user",
                assignee_sub=action_owner_sub,
            )
        now = datetime.now(timezone.utc)
        record.review_status = "reviewed"
        record.review_note = review_note
        record.reviewed_by_sub = str(actor["sub"])
        record.reviewed_by_username = username
        record.reviewed_at = now
        record.action = CaseDetectionFeedbackAction(
            disposition=disposition,
            action_status="open" if creates_action else "completed",
            action_owner_sub=owner_sub,
            action_owner_username=owner_username,
            action_due_at=action_due_at,
            completion_note=None if creates_action else review_note,
            completed_by_sub=None if creates_action else str(actor["sub"]),
            completed_by_username=None if creates_action else username,
            completed_at=None if creates_action else now,
        )
        session.flush()
        database._record_audit(
            session,
            "case_detection_feedback",
            str(record.id),
            "case_detection_feedback_reviewed",
            actor,
            {
                "case_id": record.case_id,
                "closure_at": record.closed_at.isoformat(),
                "outcome": record.outcome,
                "disposition": disposition,
                "action_owner_sub": owner_sub,
                "action_due_at": action_due_at.isoformat() if action_due_at else None,
                "review_note": review_note,
            },
        )
        session.commit()
        session.refresh(record)
        return _serialize_case_detection_feedback(record)


def update_case_detection_action(
    feedback_id: int,
    *,
    action_status: str,
    action_owner_sub: str | None,
    action_due_at: datetime | None,
    baseline_run_id: int | None,
    baseline_run_id_provided: bool = True,
    validation_run_id: int | None,
    completion_note: str | None,
    actor: dict[str, Any],
    regression_override_reason: str | None = None,
) -> dict[str, Any] | None:
    username = _actor_name(actor)
    if regression_override_reason is not None:
        regression_override_reason = regression_override_reason.strip()
        if len(regression_override_reason) < 10:
            raise ValueError("regression override reason must be at least 10 characters")
        if action_status != "completed":
            raise ValueError("regression overrides can only accompany action completion")
    regressions: list[dict[str, Any]] = []
    with database.SessionLocal() as session:
        record = session.scalar(
            select(CaseDetectionFeedback)
            .options(selectinload(CaseDetectionFeedback.action))
            .where(CaseDetectionFeedback.id == feedback_id)
            .with_for_update()
        )
        if record is None:
            return None
        action = record.action
        if action is None or record.review_status != "reviewed":
            raise ValueError("case feedback must be dispositioned before action updates")
        if action.disposition in {"no_action", "duplicate"}:
            raise ValueError("this disposition does not have an improvement action")

        owner_username = None
        owner_sub = None
        if action_owner_sub:
            owner_username, owner_sub = database.resolve_case_assignment(
                actor,
                assignment_type="user",
                assignee_sub=action_owner_sub,
            )
        if not baseline_run_id_provided and action.baseline is not None:
            baseline_run_id = action.baseline.validation_run_id
        baseline_run = (
            session.get(DetectionEvaluationRun, baseline_run_id)
            if baseline_run_id is not None
            else None
        )
        if baseline_run_id is not None and baseline_run is None:
            raise ValueError("the linked baseline evaluation run does not exist")
        if action_status == "completed":
            run = session.get(DetectionEvaluationRun, validation_run_id)
            if run is None:
                raise ValueError("the linked detection evaluation run does not exist")
            verified_techniques = set(run.verified_techniques or [])
            if run.verified_at is None or not run.verified_by_sub or not verified_techniques:
                raise ValueError("completion requires an administrator-verified evaluation run")
            missing_techniques = set(record.technique_ids or []) - verified_techniques
            if missing_techniques:
                raise ValueError(
                    "the verified evaluation run does not cover all case techniques: "
                    + ", ".join(sorted(missing_techniques))
                )
            if baseline_run is None:
                raise ValueError("completion requires a baseline evaluation run")
            if baseline_run.id == run.id:
                raise ValueError("baseline and follow-up must use different evaluation runs")
            if _utc_datetime(baseline_run.created_at) >= _utc_datetime(run.created_at):
                raise ValueError("the baseline evaluation run must predate the follow-up run")
            if (
                baseline_run.dataset_name != run.dataset_name
                or baseline_run.dataset_kind != run.dataset_kind
            ):
                raise ValueError("baseline and follow-up runs must use the same dataset and kind")
            comparisons = _action_metric_deltas(
                baseline_run,
                run,
                rule_ids=record.rule_ids or [],
                technique_ids=record.technique_ids or [],
            )
            has_linked_metrics = any(
                item["dimension"] in {"rule", "technique"} for item in comparisons
            )
            has_overall_metrics = any(
                item["dimension"] == "overall" and item["metrics"]
                for item in comparisons
            )
            if (
                (record.rule_ids or record.technique_ids) and not has_linked_metrics
            ) or (
                not (record.rule_ids or record.technique_ids) and not has_overall_metrics
            ):
                raise ValueError(
                    "baseline and follow-up runs need comparable metrics for the linked rules "
                    "or techniques"
                )
            regressions = _action_regressions(comparisons)
            if regressions and not regression_override_reason:
                blocked_at = datetime.now(timezone.utc)
                action.action_status = "blocked"
                action.action_owner_sub = owner_sub
                action.action_owner_username = owner_username
                action.action_due_at = action_due_at
                _set_action_baseline(action, baseline_run, actor, username)
                action.regression_baseline_run_id = baseline_run.id
                action.regression_validation_run_id = run.id
                action.regression_details = regressions
                action.validation_run_id = None
                action.completion_note = None
                action.completed_by_sub = None
                action.completed_by_username = None
                action.completed_at = None
                action.updated_at = blocked_at
                database._record_audit(
                    session,
                    "case_detection_feedback",
                    str(record.id),
                    "case_detection_action_regression_blocked",
                    actor,
                    {
                        "case_id": record.case_id,
                        "baseline_run_id": baseline_run.id,
                        "validation_run_id": run.id,
                        "action_owner_username": owner_username,
                        "action_due_at": (
                            action_due_at.isoformat() if action_due_at else None
                        ),
                        "regressions": regressions,
                        "remediation_status": "blocked",
                        "blocked_at": blocked_at.isoformat(),
                        "thresholds": {
                            "max_precision_recall_drop_percentage_points": (
                                MAX_ACTION_PRECISION_RECALL_DROP * 100
                            ),
                            "max_false_positive_rate_increase_percentage_points": (
                                MAX_ACTION_FALSE_POSITIVE_RATE_INCREASE * 100
                            ),
                        },
                    },
                )
                session.commit()
                raise DetectionActionRegressionBlocked(
                    _regression_gate_message(regressions)
                )
            if regression_override_reason and not regressions:
                raise ValueError(
                    "a regression override reason is only accepted when the regression gate blocks"
                )
        regression_resolution = None
        if (
            action_status == "completed"
            and action.regression_details
            and not regression_override_reason
        ):
            last_blocked_event = session.scalar(
                select(AuditLog)
                .where(
                    AuditLog.entity_type == "case_detection_feedback",
                    AuditLog.entity_id == str(record.id),
                    AuditLog.action == "case_detection_action_regression_blocked",
                )
                .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
                .limit(1)
            )
            if last_blocked_event is not None:
                resolved_at = datetime.now(timezone.utc)
                blocked_at = _utc_datetime(last_blocked_event.timestamp)
                regression_resolution = {
                    "baseline_run_id": action.regression_baseline_run_id,
                    "failed_validation_run_id": action.regression_validation_run_id,
                    "validation_run_id": validation_run_id,
                    "resolution_seconds": max(
                        0.0, (resolved_at - blocked_at).total_seconds()
                    ),
                    "regressions": action.regression_details,
                }
        previous = {
            "status": action.action_status,
            "owner_sub": action.action_owner_sub,
            "due_at": action.action_due_at.isoformat() if action.action_due_at else None,
            "baseline_run_id": (
                action.baseline.validation_run_id if action.baseline else None
            ),
            "validation_run_id": action.validation_run_id,
        }
        if action.regression_details and action_status != "completed":
            action_status = "blocked"
        action.action_status = action_status
        action.action_owner_sub = owner_sub
        action.action_owner_username = owner_username
        action.action_due_at = action_due_at
        if baseline_run_id_provided:
            if baseline_run is None:
                action.baseline = None
            else:
                _set_action_baseline(action, baseline_run, actor, username)
        if action_status == "completed":
            completed_at = datetime.now(timezone.utc)
            action.validation_run_id = validation_run_id
            action.completion_note = completion_note
            action.completed_by_sub = str(actor["sub"])
            action.completed_by_username = username
            action.completed_at = completed_at
            action.regression_baseline_run_id = None
            action.regression_validation_run_id = None
            action.regression_details = None
        else:
            action.validation_run_id = None
            action.completion_note = None
            action.completed_by_sub = None
            action.completed_by_username = None
            action.completed_at = None
        action.updated_at = datetime.now(timezone.utc)
        session.flush()
        database._record_audit(
            session,
            "case_detection_feedback",
            str(record.id),
            "case_detection_action_updated",
            actor,
            {
                "case_id": record.case_id,
                "disposition": action.disposition,
                "previous": previous,
                "status": action_status,
                "action_owner_sub": owner_sub,
                "action_due_at": action_due_at.isoformat() if action_due_at else None,
                "baseline_run_id": baseline_run_id,
                "validation_run_id": validation_run_id if action_status == "completed" else None,
                "completion_note": completion_note if action_status == "completed" else None,
                "regressions": regressions,
                "regression_override_reason": regression_override_reason,
                "regression_resolution_seconds": (
                    regression_resolution["resolution_seconds"]
                    if regression_resolution
                    else None
                ),
            },
        )
        if regression_resolution:
            database._record_audit(
                session,
                "case_detection_feedback",
                str(record.id),
                "case_detection_action_regression_remediated",
                actor,
                regression_resolution,
            )
        if regression_override_reason:
            database._record_audit(
                session,
                "case_detection_feedback",
                str(record.id),
                "case_detection_action_regression_overridden",
                actor,
                {
                    "case_id": record.case_id,
                    "baseline_run_id": baseline_run_id,
                    "validation_run_id": validation_run_id,
                    "regressions": regressions,
                    "override_reason": regression_override_reason,
                },
            )
        session.commit()
        session.refresh(record)
        return _serialize_case_detection_feedback(record)


def get_assigned_case_detection_actions(
    actor: dict[str, Any],
    *,
    limit: int = 200,
) -> dict[str, Any]:
    conditions = (
        CaseDetectionFeedbackAction.action_owner_sub == str(actor["sub"]),
        CaseDetectionFeedbackAction.action_status.in_(
            ("open", "in_progress", "blocked")
        ),
    )
    with database.SessionLocal() as session:
        total = session.scalar(
            select(func.count())
            .select_from(CaseDetectionFeedbackAction)
            .where(*conditions)
        ) or 0
        records = session.scalars(
            select(CaseDetectionFeedback)
            .join(CaseDetectionFeedbackAction)
            .options(
                selectinload(CaseDetectionFeedback.action)
                .selectinload(CaseDetectionFeedbackAction.baseline)
            )
            .where(*conditions)
            .order_by(
                CaseDetectionFeedbackAction.action_due_at.is_(None),
                CaseDetectionFeedbackAction.action_due_at,
                CaseDetectionFeedbackAction.updated_at.desc(),
            )
            .limit(max(1, min(limit, 200)))
        ).all()
    return {
        "items": [_serialize_case_detection_feedback(record) for record in records],
        "total": int(total),
    }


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
        case_closure_queue = session.scalars(
            select(CaseDetectionFeedback)
            .options(
                selectinload(CaseDetectionFeedback.action)
                .selectinload(CaseDetectionFeedbackAction.baseline)
            )
            .where(
                CaseDetectionFeedback.review_status == "pending",
            )
            .order_by(CaseDetectionFeedback.created_at.desc())
            .limit(max(1, min(limit, 200)))
        ).all()
        case_improvement_actions = session.scalars(
            select(CaseDetectionFeedback)
            .join(CaseDetectionFeedbackAction)
            .options(
                selectinload(CaseDetectionFeedback.action)
                .selectinload(CaseDetectionFeedbackAction.baseline)
            )
            .where(
                CaseDetectionFeedback.review_status == "reviewed",
                CaseDetectionFeedbackAction.action_status.in_(
                    ("open", "in_progress", "blocked")
                ),
            )
            .order_by(CaseDetectionFeedbackAction.action_due_at.asc())
            .limit(max(1, min(limit, 200)))
        ).all()
        active_case_action_total = session.scalar(
            select(func.count())
            .select_from(CaseDetectionFeedbackAction)
            .join(CaseDetectionFeedback)
            .where(
                CaseDetectionFeedback.review_status == "reviewed",
                CaseDetectionFeedbackAction.action_status.in_(
                    ("open", "in_progress", "blocked")
                ),
            )
        ) or 0
        pending_case_closure_total = session.scalar(
            select(func.count())
            .select_from(CaseDetectionFeedback)
            .where(
                CaseDetectionFeedback.review_status == "pending",
            )
        ) or 0
        recent_case_closures = session.scalars(
            select(CaseDetectionFeedback)
            .options(
                selectinload(CaseDetectionFeedback.action)
                .selectinload(CaseDetectionFeedbackAction.baseline)
            )
            .where(
                CaseDetectionFeedback.review_status == "reviewed",
                CaseDetectionFeedback.created_at >= cutoff,
            )
            .order_by(CaseDetectionFeedback.reviewed_at.desc())
            .limit(5)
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
        "pending_case_closure_total": int(pending_case_closure_total),
        "case_closure_queue": [
            _serialize_case_detection_feedback(item) for item in case_closure_queue
        ],
        "active_case_action_total": int(active_case_action_total),
        "case_improvement_actions": [
            _serialize_case_detection_feedback(item) for item in case_improvement_actions
        ],
        "recent_case_closures": [
            _serialize_case_detection_feedback(item) for item in recent_case_closures
        ],
    }


def get_case_detection_action_effectiveness(
    *,
    start_at: datetime | None = None,
    end_at: datetime | None = None,
    target: str | None = None,
    outcome: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        rows = session.execute(
            select(CaseDetectionFeedback, CaseDetectionFeedbackAction)
            .join(CaseDetectionFeedbackAction)
            .options(
                selectinload(CaseDetectionFeedback.action)
                .selectinload(CaseDetectionFeedbackAction.baseline)
            )
        ).all()
        confirmed_feedback = session.scalars(
            select(CaseDetectionFeedback).where(
                CaseDetectionFeedback.outcome == "confirmed_incident"
            )
        ).all()
        regression_audit_events = session.scalars(
            select(AuditLog)
            .where(
                AuditLog.entity_type == "case_detection_feedback",
                AuditLog.action.in_(
                    (
                        "case_detection_action_regression_blocked",
                        "case_detection_action_regression_remediated",
                        "case_detection_action_regression_overridden",
                    )
                ),
            )
            .order_by(AuditLog.timestamp, AuditLog.id)
        ).all()
        run_ids = {
            run_id
            for _, action in rows
            for run_id in (
                action.baseline.validation_run_id if action.baseline else None,
                action.validation_run_id,
            )
            if run_id is not None
        }
        for event in regression_audit_events:
            payload = event.payload if isinstance(event.payload, dict) else {}
            for key in (
                "baseline_run_id",
                "validation_run_id",
                "failed_validation_run_id",
            ):
                run_id = payload.get(key)
                if isinstance(run_id, int) and not isinstance(run_id, bool):
                    run_ids.add(run_id)
        runs = (
            session.scalars(
                select(DetectionEvaluationRun).where(
                    DetectionEvaluationRun.id.in_(run_ids)
                )
            ).all()
            if run_ids
            else []
        )

    run_by_id = {run.id: run for run in runs}
    action_rows = [
        (feedback, action)
        for feedback, action in rows
        if action.disposition not in {"no_action", "duplicate"}
    ]
    completion_durations = [
        max(
            0.0,
            (_utc_datetime(action.completed_at) - _utc_datetime(action.created_at)).total_seconds(),
        )
        for _, action in action_rows
        if action.action_status == "completed" and action.completed_at is not None
    ]
    completed_summaries = []
    metric_deltas_by_name: dict[str, list[float]] = {
        name: [] for name in ("precision", "recall", "detection_rate", "false_positive_rate")
    }
    repeat_incident_references = 0

    for feedback, action in action_rows:
        if action.action_status != "completed" or action.completed_at is None:
            continue
        baseline = (
            run_by_id.get(action.baseline.validation_run_id)
            if action.baseline
            else None
        )
        follow_up = run_by_id.get(action.validation_run_id)
        target_metrics = (
            _action_metric_deltas(
                baseline,
                follow_up,
                rule_ids=feedback.rule_ids or [],
                technique_ids=feedback.technique_ids or [],
            )
            if baseline is not None and follow_up is not None
            else []
        )
        coverage_before = (
            _target_metric_coverage(
                baseline.report or {},
                rule_ids=feedback.rule_ids or [],
                technique_ids=feedback.technique_ids or [],
            )
            if baseline is not None
            else None
        )
        coverage_after = (
            _target_metric_coverage(
                follow_up.report or {},
                rule_ids=feedback.rule_ids or [],
                technique_ids=feedback.technique_ids or [],
            )
            if follow_up is not None
            else None
        )
        verified_techniques = set(follow_up.verified_techniques or []) if follow_up else set()
        baseline_verified_techniques = (
            set(baseline.verified_techniques or []) if baseline else set()
        )
        technique_ids = {str(value) for value in (feedback.technique_ids or [])}
        verified_coverage_before = (
            len(technique_ids & baseline_verified_techniques) / len(technique_ids)
            if technique_ids
            else None
        )
        verified_coverage_after = (
            len(technique_ids & verified_techniques) / len(technique_ids)
            if technique_ids
            else None
        )

        completed_at = _utc_datetime(action.completed_at)
        related_incidents = []
        action_rules = {str(value) for value in (feedback.rule_ids or [])}
        for later_feedback in confirmed_feedback:
            if later_feedback.id == feedback.id:
                continue
            if _utc_datetime(later_feedback.created_at) <= completed_at:
                continue
            shared_rules = action_rules & {
                str(value) for value in (later_feedback.rule_ids or [])
            }
            shared_techniques = technique_ids & {
                str(value) for value in (later_feedback.technique_ids or [])
            }
            if shared_rules or shared_techniques:
                related_incidents.append({
                    "case_identifier": f"C-{later_feedback.case_id:03d}",
                    "shared_rule_ids": sorted(shared_rules),
                    "shared_technique_ids": sorted(shared_techniques),
                })
        repeat_incident_references += len(related_incidents)

        for comparison in target_metrics:
            for name, values in comparison["metrics"].items():
                if name in metric_deltas_by_name:
                    metric_deltas_by_name[name].append(values["delta"])

        completed_summaries.append({
            "feedback_id": feedback.id,
            "case_identifier": f"C-{feedback.case_id:03d}",
            "case_title": feedback.case_title,
            "disposition": action.disposition,
            "completed_at": action.completed_at.isoformat(),
            "completed_by_username": action.completed_by_username,
            "completion_seconds": max(
                0.0,
                (completed_at - _utc_datetime(action.created_at)).total_seconds(),
            ),
            "baseline_run": (
                {
                    "id": baseline.id,
                    "run_name": baseline.run_name,
                    "dataset_name": baseline.dataset_name,
                    "dataset_kind": baseline.dataset_kind,
                    "validation_status": (baseline.report or {}).get("validation_status"),
                }
                if baseline
                else None
            ),
            "follow_up_run": (
                {
                    "id": follow_up.id,
                    "run_name": follow_up.run_name,
                    "dataset_name": follow_up.dataset_name,
                    "dataset_kind": follow_up.dataset_kind,
                    "validation_status": (follow_up.report or {}).get("validation_status"),
                }
                if follow_up
                else None
            ),
            "target_metric_coverage_before": coverage_before,
            "target_metric_coverage_after": coverage_after,
            "verified_technique_coverage_before": verified_coverage_before,
            "verified_technique_coverage_after": verified_coverage_after,
            "target_metrics": target_metrics,
            "subsequent_confirmed_incidents": related_incidents,
        })

    completed_summaries.sort(key=lambda item: item["completed_at"], reverse=True)
    durations = sorted(completion_durations)
    if durations:
        middle = len(durations) // 2
        median_duration = (
            durations[middle]
            if len(durations) % 2
            else (durations[middle - 1] + durations[middle]) / 2
        )
    else:
        median_duration = None

    active_actions = [
        action for _, action in action_rows
        if action.action_status in {"open", "in_progress", "blocked"}
    ]
    all_regression_blocks = [
        event for event in regression_audit_events
        if event.action == "case_detection_action_regression_blocked"
    ]
    normalized_start = _utc_datetime(start_at) if start_at is not None else None
    normalized_end = _utc_datetime(end_at) if end_at is not None else None
    target_filter = target.strip().casefold() if target and target.strip() else None
    regressions_by_event_id: dict[int, list[dict[str, Any]]] = {}
    regression_blocks = []
    for event in all_regression_blocks:
        event_at = _utc_datetime(event.timestamp)
        if normalized_start is not None and event_at < normalized_start:
            continue
        if normalized_end is not None and event_at > normalized_end:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        raw_regressions = payload.get("regressions")
        regressions = raw_regressions if isinstance(raw_regressions, list) else []
        if target_filter is not None:
            regressions = [
                item for item in regressions
                if isinstance(item, dict)
                and item.get("dimension") in {"rule", "technique"}
                and target_filter in str(item.get("identifier", "")).casefold()
            ]
            if not regressions:
                continue
        regression_blocks.append(event)
        regressions_by_event_id[event.id] = regressions

    feedback_by_id = {feedback.id: feedback for feedback, _ in action_rows}
    action_by_feedback_id = {feedback.id: action for feedback, action in action_rows}

    def evaluation_summary(run_id: Any) -> dict[str, Any] | None:
        if not isinstance(run_id, int) or isinstance(run_id, bool):
            return None
        run = run_by_id.get(run_id)
        if run is None:
            return None
        return {
            "id": run.id,
            "run_name": run.run_name,
            "dataset_name": run.dataset_name,
            "dataset_kind": run.dataset_kind,
            "validation_status": (run.report or {}).get("validation_status"),
            "verified_by_username": run.verified_by_username,
        }

    recent_regression_events = []
    for event in regression_blocks:
        payload = event.payload if isinstance(event.payload, dict) else {}
        feedback_id = (
            int(event.entity_id)
            if event.entity_id and event.entity_id.isdigit()
            else None
        )
        feedback = feedback_by_id.get(feedback_id)
        action = action_by_feedback_id.get(feedback_id)
        case_id = feedback.case_id if feedback else payload.get("case_id")
        case_identifier = (
            f"C-{case_id:03d}"
            if isinstance(case_id, int) and not isinstance(case_id, bool)
            else f"Feedback {feedback_id}"
        )
        baseline_run_id = payload.get("baseline_run_id")
        failed_run_id = payload.get("validation_run_id")
        recent_regression_events.append({
            "audit_id": event.id,
            "feedback_id": feedback_id,
            "case_identifier": case_identifier,
            "case_title": feedback.case_title if feedback else "Case unavailable",
            "blocked_at": payload.get("blocked_at") or _utc_datetime(event.timestamp).isoformat(),
            "action_status_at_block": payload.get("remediation_status") or "blocked",
            "current_action_status": action.action_status if action else None,
            "owner_username": (
                payload.get("action_owner_username")
                or (action.action_owner_username if action else None)
            ),
            "due_at": payload.get("action_due_at") or (
                action.action_due_at.isoformat()
                if action and action.action_due_at
                else None
            ),
            "baseline_run_id": baseline_run_id,
            "baseline_run": evaluation_summary(baseline_run_id),
            "failed_run_id": failed_run_id,
            "failed_run": evaluation_summary(failed_run_id),
            "regressions": regressions_by_event_id[event.id],
            "outcome": "blocked",
            "resolution_at": None,
            "resolution_actor": None,
            "resolution_run": None,
            "resolution_seconds": None,
            "override_reason": None,
        })

    for event in regression_audit_events:
        if event.action not in {
            "case_detection_action_regression_remediated",
            "case_detection_action_regression_overridden",
        }:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        feedback_id = (
            int(event.entity_id)
            if event.entity_id and event.entity_id.isdigit()
            else None
        )
        baseline_run_id = payload.get("baseline_run_id")
        failed_run_id = payload.get("failed_validation_run_id")
        if failed_run_id is None and event.action == "case_detection_action_regression_overridden":
            failed_run_id = payload.get("validation_run_id")
        matched_event = None
        for candidate in reversed(recent_regression_events):
            if (
                candidate["outcome"] == "blocked"
                and candidate["feedback_id"] == feedback_id
                and candidate["baseline_run_id"] == baseline_run_id
                and candidate["failed_run_id"] == failed_run_id
                and candidate["audit_id"] < event.id
            ):
                matched_event = candidate
                break
        if matched_event is None:
            continue
        is_remediated = event.action == "case_detection_action_regression_remediated"
        matched_event.update({
            "outcome": "remediated" if is_remediated else "overridden",
            "resolution_at": _utc_datetime(event.timestamp).isoformat(),
            "resolution_actor": event.actor_username,
            "resolution_run": (
                evaluation_summary(payload.get("validation_run_id"))
                if is_remediated
                else None
            ),
            "resolution_seconds": (
                _metric_number(payload.get("resolution_seconds"))
                if is_remediated
                else None
            ),
            "override_reason": (
                payload.get("override_reason")
                if not is_remediated
                else None
            ),
        })

    if outcome is not None:
        recent_regression_events = [
            item for item in recent_regression_events
            if item["outcome"] == outcome
        ]
        matching_audit_ids = {
            item["audit_id"] for item in recent_regression_events
        }
        regression_blocks = [
            event for event in regression_blocks
            if event.id in matching_audit_ids
        ]

    repeat_failure_counts: dict[tuple[str, str], int] = {}
    for event in regression_blocks:
        regressions = regressions_by_event_id[event.id]
        targets = {
            (item.get("dimension"), str(item.get("identifier")))
            for item in regressions
            if isinstance(item, dict)
            and item.get("dimension") in {"rule", "technique"}
            and item.get("metric") != "unavailable"
            and item.get("identifier") is not None
        }
        for failed_target in targets:
            repeat_failure_counts[failed_target] = (
                repeat_failure_counts.get(failed_target, 0) + 1
            )
    repeat_failure_targets = [
        {
            "dimension": dimension,
            "identifier": identifier,
            "failure_count": failure_count,
        }
        for (dimension, identifier), failure_count in sorted(
            repeat_failure_counts.items(),
            key=lambda item: (-item[1], item[0][0], item[0][1]),
        )
        if failure_count > 1
    ][:20]

    recent_regression_events = sorted(
        recent_regression_events,
        key=lambda item: item["audit_id"],
        reverse=True,
    )
    total_events = len(recent_regression_events)
    page_events = recent_regression_events[offset:offset + limit]
    blocked_action_ids = {
        item["feedback_id"]
        for item in recent_regression_events
        if item["feedback_id"] is not None
        and item["current_action_status"] == "blocked"
        and item["outcome"] == "blocked"
    }
    blocked_action_count = (
        sum(1 for action in active_actions if action.action_status == "blocked")
        if (
            normalized_start is None
            and normalized_end is None
            and target_filter is None
            and outcome is None
        )
        else len(blocked_action_ids)
    )
    resolution_durations = [
        item["resolution_seconds"]
        for item in recent_regression_events
        if item["outcome"] == "remediated"
        and item["resolution_seconds"] is not None
        and item["resolution_seconds"] >= 0
    ]
    sorted_resolution_durations = sorted(resolution_durations)
    if sorted_resolution_durations:
        middle = len(sorted_resolution_durations) // 2
        median_regression_resolution = (
            sorted_resolution_durations[middle]
            if len(sorted_resolution_durations) % 2
            else (
                sorted_resolution_durations[middle - 1]
                + sorted_resolution_durations[middle]
            ) / 2
        )
    else:
        median_regression_resolution = None
    return {
        "total_actions": len(action_rows),
        "active_actions": len(active_actions),
        "completed_actions": len(completed_summaries),
        "overdue_actions": sum(
            1
            for action in active_actions
            if action.action_due_at is not None
            and _utc_datetime(action.action_due_at) < now
        ),
        "mean_completion_seconds": (
            sum(durations) / len(durations) if durations else None
        ),
        "median_completion_seconds": median_duration,
        "paired_actions": sum(
            1 for item in completed_summaries if item["target_metrics"]
        ),
        "mean_metric_deltas": {
            name: (
                sum(values) / len(values) if values else None
            )
            for name, values in metric_deltas_by_name.items()
        },
        "regression_policy": {
            "max_precision_recall_drop_percentage_points": (
                MAX_ACTION_PRECISION_RECALL_DROP * 100
            ),
            "max_false_positive_rate_increase_percentage_points": (
                MAX_ACTION_FALSE_POSITIVE_RATE_INCREASE * 100
            ),
        },
        "regression_remediation": {
            "blocked_actions": blocked_action_count,
            "block_events": len(regression_blocks),
            "resolved_count": len(resolution_durations),
            "mean_resolution_seconds": (
                sum(resolution_durations) / len(resolution_durations)
                if resolution_durations
                else None
            ),
            "median_resolution_seconds": median_regression_resolution,
            "repeat_failure_targets": repeat_failure_targets,
            "recent_events": page_events,
            "total_events": total_events,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(page_events) < total_events,
            "outcome": outcome,
        },
        "repeat_incident_references": repeat_incident_references,
        "recent_completed_actions": completed_summaries[:50],
        "interpretation_note": (
            "Comparisons use matched dataset names and kinds. Results are descriptive, "
            "not proof that an action caused a change or that the test sample represents production."
        ),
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
        if report.get("synthetic_records_included") is True:
            raise ValueError(
                "evaluation reports that include synthetic records cannot validate techniques"
            )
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


def _channel_expression():
    """Return the normalized channel expression used for source health.

    On PostgreSQL the literal form matches ``ix_ingested_events_channel_received_at``.
    SQLAlchemy's JSON accessor adds a ``CAST(... AS VARCHAR)``, which Postgres
    treats as a different expression and cannot serve from that index.
    """
    if database.engine.dialect.name == "postgresql":
        return literal_column(
            "lower(COALESCE("
            "normalized_event ->> 'channel', "
            "normalized_event -> 'fields' ->> 'Channel'"
            "))"
        )
    return func.lower(
        func.coalesce(
            IngestedEvent.normalized_event["channel"].as_string(),
            IngestedEvent.normalized_event["fields"]["Channel"].as_string(),
        )
    )


def _source_health_conditions(
    since: datetime,
    channels: list[str] | None,
    source_types: list[str] | None,
):
    """Build the index-friendly predicates for source-health sampling."""
    channel_values = sorted(
        {str(value).casefold() for value in (channels or []) if value}
    )
    source_type_values = sorted(
        {str(value).casefold() for value in (source_types or []) if value}
    )
    base_conditions = [
        IngestedEvent.received_at >= since,
        IngestedEvent.synthetic.is_(False),
    ]
    channel_condition = (
        _channel_expression().in_(channel_values) if channel_values else None
    )
    source_type_condition = (
        func.lower(IngestedEvent.source_type).in_(source_type_values)
        if source_type_values
        else None
    )
    return base_conditions, channel_condition, source_type_condition


def _source_health_union_ids(
    base_conditions: list[Any],
    channel_condition: Any,
    source_type_condition: Any,
):
    channel_ids = select(IngestedEvent.id).where(
        *base_conditions, channel_condition
    )
    source_type_ids = select(IngestedEvent.id).where(
        *base_conditions, source_type_condition
    )
    return union(channel_ids, source_type_ids).subquery()


def count_source_health_events(
    since: datetime,
    *,
    channels: list[str] | None = None,
    source_types: list[str] | None = None,
) -> int:
    """Count matching recent, non-synthetic events for the expected sources."""
    base_conditions, channel_condition, source_type_condition = (
        _source_health_conditions(since, channels, source_types)
    )
    with database.SessionLocal() as session:
        if channel_condition is not None and source_type_condition is not None:
            matching_ids = _source_health_union_ids(
                base_conditions, channel_condition, source_type_condition
            )
            return int(
                session.scalar(select(func.count()).select_from(matching_ids)) or 0
            )
        conditions = list(base_conditions)
        if channel_condition is not None:
            conditions.append(channel_condition)
        if source_type_condition is not None:
            conditions.append(source_type_condition)
        return int(
            session.scalar(
                select(func.count(IngestedEvent.id)).where(and_(*conditions))
            )
            or 0
        )


def get_source_health_events(
    since: datetime,
    *,
    limit: int = 10_000,
    channels: list[str] | None = None,
    source_types: list[str] | None = None,
    include_log: bool = True,
    include_total: bool = True,
) -> tuple[list[dict[str, Any]], int]:
    """Return a bounded sample of recent, non-synthetic ingested events.

    When ``channels``/``source_types`` are supplied, the sample is restricted
    to the configured expected sources. Otherwise a single high-volume feed can
    fill the newest-N window and hide every other source from health reporting.
    When ``include_total`` is false, fetch one extra row to signal truncation
    rather than counting every matching event.
    """
    base_conditions, channel_condition, source_type_condition = (
        _source_health_conditions(since, channels, source_types)
    )
    normalized_channel = IngestedEvent.normalized_event["channel"].as_string()
    fields_channel = (
        IngestedEvent.normalized_event["fields"]["Channel"].as_string()
    )
    normalized_event_id = (
        IngestedEvent.normalized_event["event_id"].as_string()
    )
    fields_event_id = (
        IngestedEvent.normalized_event["fields"]["EventID"].as_string()
    )
    normalized_log = IngestedEvent.normalized_event["log"].as_string()
    columns = (
        IngestedEvent.received_at,
        IngestedEvent.source_type,
        IngestedEvent.hostname,
        IngestedEvent.event_time,
        IngestedEvent.event_id,
        normalized_channel,
        fields_channel,
        normalized_event_id,
        fields_event_id,
        normalized_log if include_log else literal_column("NULL"),
        IngestedEvent.id,
    )
    order_by = (IngestedEvent.received_at.desc(), IngestedEvent.id.desc())
    query_limit = limit if include_total else limit + 1
    with database.SessionLocal() as session:
        if channel_condition is not None and source_type_condition is not None:
            # UNION the two index-friendly predicates instead of OR-ing them.
            # An OR forces a scan of every event in the window, so a silent
            # channel/source_type pair cannot be proven absent cheaply.
            matching_ids = _source_health_union_ids(
                base_conditions, channel_condition, source_type_condition
            )
            if include_total:
                total = session.scalar(
                    select(func.count()).select_from(matching_ids)
                ) or 0
            rows = session.execute(
                select(*columns)
                .join(matching_ids, matching_ids.c.id == IngestedEvent.id)
                .order_by(*order_by)
                .limit(query_limit)
            ).all()
        else:
            conditions = list(base_conditions)
            if channel_condition is not None:
                conditions.append(channel_condition)
            if source_type_condition is not None:
                conditions.append(source_type_condition)
            where_clause = and_(*conditions)
            if include_total:
                total = session.scalar(
                    select(func.count(IngestedEvent.id)).where(where_clause)
                ) or 0
            rows = session.execute(
                select(*columns)
                .where(where_clause)
                .order_by(*order_by)
                .limit(query_limit)
            ).all()
    if not include_total:
        total = len(rows)
        rows = rows[:limit]
    events = []
    for (
        received_at,
        source_type,
        hostname,
        event_time,
        event_id,
        channel,
        fields_channel,
        normalized_event_id,
        fields_event_id,
        log,
        row_id,
    ) in rows:
        # Older queued records stored the event ID only in the normalized
        # payload. Fall back to it so source-health reporting does not mark
        # historical events as missing a required field.
        reported_event_id = event_id
        if reported_event_id in (None, ""):
            reported_event_id = normalized_event_id or fields_event_id
        events.append({
            "id": row_id,
            "received_at": received_at,
            "source_type": source_type,
            "hostname": hostname,
            "event": {
                "hostname": hostname,
                "event_time": event_time,
                "channel": channel if channel is not None else fields_channel,
                "event_id": reported_event_id,
                "log": log,
            },
        })
    return events, int(total)


def record_source_health_statuses(
    sources: list[dict[str, Any]],
    *,
    evaluated_at: datetime,
) -> list[dict[str, Any]]:
    """Persist health transitions while retaining unknown samples as unknown."""
    transitions = []
    active_statuses = {"degraded", "delayed", "silent", "stale"}
    with database.SessionLocal() as session:
        for source in sources:
            status = source["status"]
            if status == "unverified_sample_limit":
                continue
            if status not in active_statuses | {"healthy"}:
                raise ValueError(f"unsupported source health status: {status}")
            state = session.scalar(
                select(DetectionSourceHealthState)
                .where(DetectionSourceHealthState.source_id == source["source_id"])
                .with_for_update()
            )
            previous_status = state.status if state is not None else None
            if state is None:
                state = DetectionSourceHealthState(
                    source_id=source["source_id"],
                    status=status,
                    details=source,
                    status_since=evaluated_at,
                    last_evaluated_at=evaluated_at,
                )
                session.add(state)
            else:
                state.status = status
                state.details = source
                state.last_evaluated_at = evaluated_at
                if status != previous_status:
                    state.status_since = evaluated_at

            if status == previous_status:
                continue
            if status in active_statuses:
                event_type = "opened" if previous_status not in active_statuses else "changed"
            elif previous_status in active_statuses:
                event_type = "recovered"
            else:
                continue
            event = DetectionSourceHealthEvent(
                source_id=source["source_id"],
                event_type=event_type,
                previous_status=previous_status,
                status=status,
                details=source,
                occurred_at=evaluated_at,
            )
            session.add(event)
            transitions.append({
                "source_id": source["source_id"],
                "event_type": event_type,
                "previous_status": previous_status,
                "status": status,
            })
        session.execute(
            delete(DetectionSourceHealthEvent).where(
                DetectionSourceHealthEvent.occurred_at
                < evaluated_at - timedelta(days=90)
            )
        )
        session.commit()
    return transitions


def get_source_health_alerts(
    source_ids: list[str],
    *,
    history_limit: int = 25,
) -> dict[str, Any]:
    if not source_ids:
        return {"active": [], "history": []}
    active_statuses = {"degraded", "delayed", "silent", "stale"}
    with database.SessionLocal() as session:
        states = session.scalars(
            select(DetectionSourceHealthState)
            .where(
                DetectionSourceHealthState.source_id.in_(source_ids),
                DetectionSourceHealthState.status.in_(active_statuses),
            )
            .order_by(DetectionSourceHealthState.status_since.desc())
        ).all()
        events = session.scalars(
            select(DetectionSourceHealthEvent)
            .where(DetectionSourceHealthEvent.source_id.in_(source_ids))
            .order_by(
                DetectionSourceHealthEvent.occurred_at.desc(),
                DetectionSourceHealthEvent.id.desc(),
            )
            .limit(history_limit)
        ).all()
    return {
        "active": [
            {
                "source_id": state.source_id,
                "status": state.status,
                "severity": "error" if state.status == "silent" else "warning",
                "details": state.details,
                "status_since": state.status_since.isoformat(),
                "last_evaluated_at": state.last_evaluated_at.isoformat(),
            }
            for state in states
        ],
        "history": [
            {
                "id": event.id,
                "source_id": event.source_id,
                "event_type": event.event_type,
                "previous_status": event.previous_status,
                "status": event.status,
                "details": event.details,
                "occurred_at": event.occurred_at.isoformat(),
            }
            for event in events
        ],
    }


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
