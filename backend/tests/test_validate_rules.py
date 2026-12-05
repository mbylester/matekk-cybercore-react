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
