from app.services.attack_taxonomy import classify_attack


def test_classifies_web_sql_injection_from_rule_title():
    result = classify_attack(description="Web request contains SQL injection payload")

    assert result["attack_type"] == "SQL injection"
    assert result["attack_category"] == "sql_injection"


def test_classifies_scanner_and_fuzzing_separately():
    scanner = classify_attack(description="Scanner user agent or sensitive web path")
    fuzzing = classify_attack(description="Repeated web not-found responses from one source")

    assert scanner["attack_type"] == "Vulnerability scanning"
    assert fuzzing["attack_type"] == "Web fuzzing / path discovery"


def test_classifies_brute_force_and_lateral_movement():
    brute_force = classify_attack(description="SSH brute force: repeated failures from same source")
    lateral = classify_attack(description="PsExec remote execution")

    assert brute_force["attack_type"] == "Brute force"
    assert lateral["attack_type"] == "Lateral movement"


def test_extracts_scanner_tool_from_event_evidence():
    result = classify_attack(
        description="Scanner user agent or sensitive web path",
        evidence="UserAgent=SpiderFoot/4.0; Message=GET /.git/config",
    )

    assert result["attack_type"] == "Vulnerability scanning"
    assert result["attack_tool"] == "SpiderFoot"


def test_observed_tool_field_takes_precedence_over_rule_title():
    result = classify_attack(
        description="Hydra brute force: repeated failures",
        evidence="UserAgent=SpiderFoot/4.0; Message=GET /.git/config",
    )

    assert result["attack_tool"] == "SpiderFoot"


def test_extracts_tool_from_structured_sensor_signature():
    result = classify_attack(
        description="Suricata network scan alert detected",
        evidence="AlertSignature=ET SCAN Nmap SYN; AlertCategory=Scan",
    )

    assert result["attack_tool"] == "Nmap"


def test_recognizes_additional_tooling_in_process_evidence():
    result = classify_attack(
        description="Domain account discovery",
        evidence="CommandLine=SharpHound.exe -c All",
    )

    assert result["attack_tool"] == "SharpHound"


def test_owasp_zap_requires_a_product_signature():
    generic = classify_attack(
        description="Routine application event",
        evidence="Message=The cache will zap old entries",
    )
    zap = classify_attack(
        description="Vulnerability scanner alert",
        evidence="UserAgent=ZAP/2.15.0",
    )

    assert generic["attack_tool"] is None
    assert zap["attack_tool"] == "OWASP ZAP"


def test_falls_back_to_mitre_tactic_then_generic_label():
    tactic = classify_attack(
        description="Novel activity observed",
        mitre_technique="T1595.002",
    )
    generic = classify_attack(description="Novel activity observed")

    assert tactic["attack_type"] == "Reconnaissance"
    assert tactic["attack_category"] == "mitre_tactic"
    assert generic["attack_type"] == "Detection rule match"
    assert generic["attack_category"] == "other"
