import json

from app.rules.sigma_loader import _read_yaml, load_converted_rules
from tools import validate_rules


def test_validate_report_includes_each_converted_rule_once(monkeypatch):
    converted_root = validate_rules.ROOT / "app/rules/sigma_converted"
    converted_paths = sorted(converted_root.rglob("*.yml"))
    raw_by_file = {
        path.relative_to(validate_rules.ROOT).as_posix(): _read_yaml(path)
        for path in converted_paths
    }
    matcher_files = {
        name for name, raw in raw_by_file.items()
        if raw["runtime"]["type"] == "matcher"
    }
    compiled_files = set()
    pysigma_files = set()
    real_compile = validate_rules.compile_sigma_rule
    real_validate = validate_rules.validate_with_pysigma

    def record_compile(raw, path):
        compiled_files.add(path.relative_to(validate_rules.ROOT).as_posix())
        return real_compile(raw, path)

    def record_pysigma(path):
        pysigma_files.add(path.relative_to(validate_rules.ROOT).as_posix())
        return real_validate(path)

    monkeypatch.setattr(validate_rules, "compile_sigma_rule", record_compile)
    monkeypatch.setattr(validate_rules, "validate_with_pysigma", record_pysigma)

    report = validate_rules.validate()

    assert report["errors"] == []
    converted_rows = [
        row for row in report["rules"] if row["rule_set"] == "converted"
    ]
    assert {row["file"] for row in converted_rows} == set(raw_by_file)
    assert len(converted_rows) == len(raw_by_file)
    assert len(report["rules"]) == len({row["rule_id"] for row in report["rules"]})
    assert {row["rule_id"] for row in converted_rows} == set(
        load_converted_rules()["rule_ids"]
    )
    assert matcher_files <= compiled_files
    assert matcher_files <= pysigma_files
    converted_pysigma_files = pysigma_files & set(raw_by_file)
    assert converted_pysigma_files == matcher_files
    assert all(
        row["validation"] == (
            "sigma+runtime" if row["runtime_type"] == "matcher" else "runtime"
        )
        for row in converted_rows
    )
    assert report["summary"]["converted"] == len(converted_rows)
    assert all(
        row["default_enabled"] == {"dev": True, "test": True, "prod": False}
        for row in converted_rows
        if row["status"] == "testing"
    )
    assert report["summary"]["converted_by_runtime"] == {
        kind: sum(row["runtime_type"] == kind for row in converted_rows)
        for kind in validate_rules.CONVERTED_RUNTIME_TYPES
    }


def test_active_rules_with_the_same_logic_are_rejected(monkeypatch):
    read_rule = validate_rules._read_yaml

    def reactivate(path):
        raw = read_rule(path)
        return {**raw, "status": "experimental"} if raw.get("rule_id") == 5817 else raw

    monkeypatch.setattr(validate_rules, "_read_yaml", reactivate)
    errors = validate_rules.validate()["errors"]
    assert len(errors) == 1
    assert "rule 5817 has the same logic as rule 5766" in errors[0]


def test_converted_rules_must_name_attack_and_benign_samples(monkeypatch):
    read_rule = validate_rules._read_yaml

    def drop_samples(path):
        raw = read_rule(path)
        if raw.get("rule_id") == 9201:
            raw = {key: value for key, value in raw.items() if key != "test_events"}
        if raw.get("rule_id") == 9203:
            raw = {**raw, "test_events": {"positive": "missing", "negative": "converted.9203.negative"}}
        return raw

    monkeypatch.setattr(validate_rules, "_read_yaml", drop_samples)
    errors = validate_rules.validate()["errors"]
    assert len(errors) == 2
    assert "need positive and negative event fixture references" in errors[0] + errors[1]
    assert any("'missing' is missing" in error for error in errors)


def test_committed_availability_report_is_current():
    committed = json.loads(
        (validate_rules.ROOT / "rule_availability_report.json").read_text(encoding="utf-8")
    )
    assert committed == json.loads(json.dumps(validate_rules.validate()))
