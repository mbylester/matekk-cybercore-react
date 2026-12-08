"""Derive a human-readable attack type from a detection rule match.

The Sigma rule remains the source of truth for *why* an alert fired. This
module only adds an analyst-facing label (for example "SQL injection" or
"Brute force") so the alert queue does not show a bare rule name. It is
deliberately derived and cached in the alert payload; no database migration
or new rule metadata is required.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

_ATTACK_V14_DATA_PATH = (
    Path(__file__).resolve().parents[1] / "data" / "attack_v14_techniques.json"
)

# Ordered most-specific first. The first matching entry wins.
_KEYWORD_RULES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "sql_injection",
        "SQL injection",
        (r"\bsql\s*injection\b", r"\bsqli\b", r"\bsql\b.*\bpayload\b"),
    ),
    (
        "xss",
        "Cross-site scripting (XSS)",
        (r"cross[- ]site scripting", r"\bxss\b", r"script injection"),
    ),
    (
        "command_injection",
        "Command injection / web shell",
        (r"command injection", r"os command", r"web ?shell", r"code injection"),
    ),
    (
        "path_traversal",
        "Path traversal / file inclusion",
        (r"path traversal", r"directory traversal", r"file inclusion", r"\blfi\b", r"\brfi\b"),
    ),
    (
        "ssrf",
        "Server-side request forgery (SSRF)",
        (r"server[- ]side request forgery", r"\bssrf\b"),
    ),
    (
        "xxe",
        "XML external entity (XXE)",
        (r"xml external entity", r"\bxxe\b"),
    ),
    (
        "deserialization",
        "Insecure deserialization",
        (r"deserializ",),
    ),
    (
        "web_exploitation",
        "Web exploitation",
        (
            r"web.*exploit",
            r"exploit.*web",
            r"web server worker process spawned",
            r"server software component",
            r"web attack",
            r"public[- ]facing application",
        ),
    ),
    (
        "password_cracking",
        "Password cracking",
        (r"password hash cracking", r"\bhashcat\b", r"john the ripper", r"cracking utility"),
    ),
    (
        "brute_force",
        "Brute force",
        (
            r"brute[- ]?force",
            r"password spray",
            r"credential stuffing",
            r"(?:logon|login|auth).*failures.*(?:success|distinct|repeated)",
            r"repeated.*(?:logon|login|auth).*fail",
            r"repeated .*failures",
        ),
    ),
    (
        "mfa_fatigue",
        "MFA fatigue / push bombing",
        (r"mfa fatigue", r"push (?:denial|bombing)", r"repeated push"),
    ),
    (
        "auth_failure",
        "Authentication failure",
        (
            r"authentication failed",
            r"logon failure",
            r"failed login",
            r"invalid user",
            r"login attempt with invalid",
        ),
    ),
    (
        "fuzzing",
        "Web fuzzing / path discovery",
        (
            r"\bfuzz",
            r"wordlist",
            r"not[- ]found responses",
            r"404.*(?:burst|wordlist)",
            r"web 404",
            r"directory (?:brute|enumeration)",
            r"path (?:discovery|brute|enumeration)",
            r"sensitive[- ]path (?:requests|burst)",
            r"content discovery",
        ),
    ),
    (
        "phishing",
        "Phishing / social engineering",
        (
            r"phish",
            r"credential[- ]harvest",
            r"spearphish",
            r"email.*(?:malicious|payload|attachment|url)",
            r"inbound email.*(?:credential|high-risk|executable)",
            r"email client spawned",
        ),
    ),
    (
        "dns_anomaly",
        "DNS anomaly / high-volume queries",
        (
            r"high[- ]volume dns",
            r"dns anomaly",
            r"dns.*(?:beacon|tunnel|dga|fast flux)",
            r"domain generation algorithm",
        ),
    ),
    (
        "network_scan",
        "Network scanning / port sweep",
        (
            r"\bnmap\b",
            r"\bmasscan\b",
            r"port sweep",
            r"multiple destination ports",
            r"multiple destination ip",
            r"network (?:service )?scan",
            r"port scan",
            r"blocked connections to multiple",
            r"firewall source scans",
        ),
    ),
    (
        "scanner",
        "Vulnerability scanning",
        (
            r"scanner",
            r"scanning",
            r"\bnikto\b",
            r"\bnessus\b",
            r"\bopenvas\b",
            r"acunetix",
            r"\bsqlmap\b",
            r"\bnuclei\b",
            r"\bburp\b",
            r"\bzgrab\b",
            r"vulnerability scan",
        ),
    ),
    (
        "credential_dumping",
        "Credential dumping",
        (
            r"lsass",
            r"credential dump",
            r"dump.*credential",
            r"sam hive",
            r"\bntds\b",
            r"lsa secrets",
            r"dcsync",
            r"cached domain credential",
            r"process memory.*credential",
            r"shadow file",
            r"ssh private key",
            r"password filter",
            r"wdigest",
        ),
    ),
    (
        "input_capture",
        "Input capture / keylogging",
        (
            r"keylog",
            r"input capture",
            r"keyboard hook",
            r"clipboard",
            r"screen capture",
            r"microphone",
            r"webcam",
        ),
    ),
    (
        "exfiltration",
        "Data exfiltration",
        (
            r"exfiltrat",
            r"archive then upload",
            r"bulk cloud storage upload",
            r"outbound file upload",
            r"upload.*(?:ftp|cloud|webhook)",
            r"data.*(?:staged|transfer).*outbound",
        ),
    ),
    (
        "command_and_control",
        "Command and control",
        (
            r"reverse shell",
            r"beacon",
            r"command[- ]and[- ]control",
            r"\bc2\b",
            r"cobalt strike",
            r"domain fronting",
            r"proxy.*tunnel",
            r"non-standard port.*c2",
            r"encrypted channel",
        ),
    ),
    (
        "ransomware",
        "Ransomware / destructive impact",
        (r"ransom", r"mass file encryption", r"encrypt.*files", r"file encryption indicator"),
    ),
    (
        "inhibit_recovery",
        "Inhibit recovery",
        (
            r"shadow copy deletion",
            r"inhibit system recovery",
            r"recovery data removal",
            r"boot recovery deletion",
            r"\bvssadmin\b",
        ),
    ),
    (
        "account_manipulation",
        "Account or permission manipulation",
        (
            r"account created",
            r"account enabled",
            r"account deletion",
            r"account disable",
            r"member added",
            r"group membership",
            r"role manipulation",
            r"delegate permission",
            r"mailbox delegate",
            r"rogue device",
            r"create account",
            r"permissions modification",
        ),
    ),
    (
        "lateral_movement",
        "Lateral movement",
        (
            r"lateral movement",
            r"\bpsexec\b",
            r"\bwinrm\b",
            r"remote execution",
            r"remote service",
            r"rdp session",
            r"administrative share",
            r"pass-the-hash",
            r"pass-the-ticket",
            r"remote interactive logon",
            r"\bsmb\b",
            r"\bdcom\b",
            r"\bvnc\b",
        ),
    ),
    (
        "privilege_escalation",
        "Privilege escalation",
        (
            r"privilege escalation",
            r"uac bypass",
            r"\bsudo\b",
            r"\bsuid\b",
            r"setuid",
            r"token (?:manipulation|impersonation)",
            r"\bpotato\b",
            r"kernel.*exploit",
            r"local privilege",
            r"auto-elevat",
            r"sid-history",
        ),
    ),
    (
        "persistence",
        "Persistence",
        (
            r"persistence",
            r"run key",
            r"startup folder",
            r"scheduled task",
            r"\bcron\b",
            r"\bsystemd\b",
            r"service installed",
            r"service creation",
            r"logon script",
            r"winlogon",
            r"appinit",
            r"active setup",
            r"authorized_keys",
            r"xdg autostart",
            r"shell profile",
            r"office.*startup",
            r"wmi subscription",
            r"transport agent",
            r"inbox rule",
            r"outlook rule",
            r"browser extension",
            r"authentication package",
            r"\bssp\b",
        ),
    ),
    (
        "malware",
        "Malware / suspicious binary",
        (
            r"crypto miner",
            r"\bminer\b",
            r"malware",
            r"\byara\b",
            r"payload",
            r"trojan",
            r"backdoor",
            r"rootkit",
            r"\bworm\b",
            r"remote access software",
            r"archive.*(?:staging|encrypted)",
        ),
    ),
    (
        "defense_evasion",
        "Defense evasion",
        (
            r"defense evasion",
            r"audit log cleared",
            r"log clearing",
            r"clear.*(?:log|history)",
            r"disable.*(?:logging|firewall|defender|protection|security)",
            r"tamper",
            r"exclusion",
            r"obfuscat",
            r"masquerad",
            r"hidden",
            r"timestomp",
            r"mark-of-the-web",
            r"indicator removal",
            r"process injection",
            r"dll (?:hijack|side-load|injection)",
            r"reflective",
            r"packed",
            r"steganograph",
            r"driver.*load",
        ),
    ),
    (
        "discovery",
        "Discovery / enumeration",
        (
            r"discovery",
            r"enumeration",
            r"enumerat",
            r"whoami",
            r"systeminfo",
            r"ipconfig",
            r"\bquser\b",
            r"netstat",
            r"\bqprocess\b",
            r"\bnltest\b",
            r"gpresult",
            r"driverquery",
            r"\bfsutil\b",
            r"\bw32tm\b",
            r"powercfg",
            r"security.*log enumeration",
            r"system language",
            r"virtualization.*check",
            r"software discovery",
            r"peripheral",
            r"\bwlan\b",
            r"external ip",
        ),
    ),
    (
        "reconnaissance",
        "Reconnaissance",
        (
            r"reconnaissance",
            r"active scanning",
            r"host information",
            r"employee directory",
            r"organization.*(?:location|relationship)",
            r"web scrap",
            r"contact.*(?:directory|page)",
            r"vendor.*portal",
            r"partner.*portal",
            r"information endpoint",
            r"\bosint\b",
        ),
    ),
    (
        "execution",
        "Execution",
        (
            r"execution",
            r"command shell",
            r"script execution",
            r"powershell",
            r"office.*script",
            r"lolbin",
            r"proxy execution",
            r"user execution",
            r"malicious file execution",
            r"piped to shell",
            r"certutil",
            r"mshta",
            r"rundll32",
            r"regsvr32",
            r"msbuild",
            r"installutil",
            r"\bwmic\b",
            r"python.*(?:socket|subprocess)",
            r"node\.js",
        ),
    ),
    (
        "cloud",
        "Cloud control-plane abuse",
        (
            r"\baws\b",
            r"cloudtrail",
            r"s3 bucket",
            r"security group",
            r"secrets manager",
            r"\bimds\b",
            r"\bazure\b",
            r"\bentra\b",
            r"\bm365\b",
            r"sharepoint",
            r"onedrive",
            r"keycloak",
            r"federation",
            r"\bsaml\b",
        ),
    ),
)

_TACTIC_LABELS = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource development",
    "initial-access": "Initial access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege escalation",
    "defense-evasion": "Defense evasion",
    "credential-access": "Credential access",
    "discovery": "Discovery / enumeration",
    "lateral-movement": "Lateral movement",
    "collection": "Collection",
    "command-and-control": "Command and control",
    "exfiltration": "Data exfiltration",
    "impact": "Impact / destructive activity",
}

# Tools worth naming in the alert queue. Matching is case-insensitive and
# token-based, so it works on user-agent strings and rule evidence alike.
_TOOL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in (
        ("SpiderFoot", r"\bspiderfoot\b"),
        ("sqlmap", r"\bsqlmap\b"),
        ("Nikto", r"\bnikto\b"),
        ("Nmap", r"\bnmap\b"),
        ("Masscan", r"\bmasscan\b"),
        ("Nuclei", r"\bnuclei\b"),
        ("ffuf", r"\bffuf\b"),
        ("Gobuster", r"\bgobuster\b"),
        (
            "DirB",
            r"\bdirb\b|Mozilla/4\.0\s*\(compatible;\s*MSIE 6\.0;\s*Windows NT 5\.1\)",
        ),
        ("DirBuster", r"\bdirbuster\b"),
        ("Feroxbuster", r"\bferoxbuster\b"),
        ("wfuzz", r"\bwfuzz\b"),
        ("WPScan", r"\bwpscan\b"),
        ("Burp Suite", r"\bburp\b"),
        ("OWASP ZAP", r"\bowasp[\s-]*zap\b|\bzaproxy\b|\bzap/\d+(?:\.\d+)*\b"),
        ("Acunetix", r"acunetix"),
        ("Nessus", r"\bnessus\b"),
        ("OpenVAS", r"\bopenvas\b"),
        ("ZMap", r"\bzmap(?:\.exe)?\b"),
        ("Arachni", r"\barachni\b"),
        ("WhatWeb", r"\bwhatweb\b"),
        ("Hydra", r"\bhydra\b"),
        ("Medusa", r"\bmedusa\b"),
        ("Cobalt Strike", r"cobalt strike"),
        ("Metasploit", r"metasploit|\bmsfconsole\b"),
        ("GetUserSPNs", r"\bgetuserspns(?:\.py)?\b"),
        ("GetNPUsers", r"\bgetnpusers(?:\.py)?\b"),
        ("Certipy", r"\bcertipy(?:\.exe)?\b"),
        ("Certify", r"\bcertify(?:\.exe)?\b"),
        ("SharpHound", r"\bsharphound(?:\.exe)?\b"),
        ("BloodHound", r"\bbloodhound(?:\.exe)?\b"),
        ("PowerView", r"\bpowershell(?:\.exe)?[^\r\n]*\bpowerview\b|\bpowerview\b"),
        ("SharpKatz", r"\bsharpkatz(?:\.exe)?\b"),
        ("SharpGPOAbuse", r"\bsharpgpoabuse(?:\.exe)?\b"),
        ("Seatbelt", r"\bseatbelt(?:\.exe)?\b"),
        ("DSInternals", r"\bdsinternals\b"),
        ("Inveigh", r"\binveigh(?:\.ps1)?\b"),
        ("ntlmrelayx", r"\bntlmrelayx(?:\.py)?\b"),
        ("CrackMapExec", r"\bcrackmapexec(?:\.exe)?\b"),
        ("NetExec", r"\bnetexec(?:\.exe)?\b"),
        ("Evil-WinRM", r"\bevil[- ]winrm(?:\.rb)?\b"),
        ("Responder", r"\bresponder\b"),
        ("Impacket", r"impacket"),
        ("Mimikatz", r"mimikatz"),
        ("Rubeus", r"\brubeus\b"),
        ("Hashcat", r"\bhashcat\b"),
        (
            "John the Ripper",
            r"\bjohn(?:\.exe)?(?:\s+the\s+ripper\b|\s+--?(?:wordlist|incremental|show|test|format)\b)",
        ),
        ("Rclone", r"\brclone\b"),
        ("AzCopy", r"\bazcopy\b"),
        ("Chisel", r"\bchisel\b"),
        ("Plink", r"\bplink\b"),
    )
)

_TOOL_EVIDENCE_FIELDS = (
    "useragent",
    "image",
    "processname",
    "commandline",
    "alertsignature",
    "signature",
)
_EVIDENCE_FIELD_RE = re.compile(r"(?:^|;\s*)([A-Za-z][A-Za-z0-9_]*)=([^;]*)")


@lru_cache(maxsize=1)
def _attack_techniques() -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(_ATTACK_V14_DATA_PATH.read_text(encoding="utf-8"))
        techniques = data.get("techniques", [])
    except (OSError, ValueError):
        return {}
    return {
        item["id"]: {
            "name": item.get("name"),
            "tactics": item.get("tactics", []),
        }
        for item in techniques
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }


def _tactic_label(mitre_technique: str | None) -> str | None:
    if not mitre_technique:
        return None
    technique = _attack_techniques().get(mitre_technique)
    if not technique:
        # Parent techniques share the same prefix as their sub-techniques.
        parent = mitre_technique.split(".", 1)[0]
        technique = _attack_techniques().get(parent)
    if not technique:
        return None
    for tactic in technique.get("tactics", []):
        label = _TACTIC_LABELS.get(str(tactic).casefold())
        if label:
            return label
    return None


def _find_tool_in_text(text: str) -> str | None:
    for name, pattern in _TOOL_PATTERNS:
        if pattern.search(text):
            return name
    return None


def _find_tool(description: str, evidence: str) -> str | None:
    evidence_fields = {
        name.casefold(): value.strip()
        for name, value in _EVIDENCE_FIELD_RE.findall(evidence)
    }
    for field in _TOOL_EVIDENCE_FIELDS:
        tool = _find_tool_in_text(evidence_fields.get(field, ""))
        if tool:
            return tool
    return _find_tool_in_text(evidence) or _find_tool_in_text(description)


def classify_attack(
    *,
    description: str,
    mitre_technique: str | None = None,
    evidence: str | None = None,
) -> dict[str, str | None]:
    """Return an analyst-facing attack classification for one alert.

    ``description`` is the Sigma rule title. ``evidence`` is optional raw event
    text; it is only used to recognise the tool that produced the activity.
    """
    title = description or ""
    event_evidence = evidence or ""
    for category, label, patterns in _KEYWORD_RULES:
        if any(re.search(pattern, title, re.IGNORECASE) for pattern in patterns):
            return {
                "attack_type": label,
                "attack_category": category,
                "attack_tool": _find_tool(title, event_evidence),
            }

    tactic_label = _tactic_label(mitre_technique)
    if tactic_label:
        return {
            "attack_type": tactic_label,
            "attack_category": "mitre_tactic",
            "attack_tool": _find_tool(title, event_evidence),
        }

    return {
        "attack_type": "Detection rule match",
        "attack_category": "other",
        "attack_tool": _find_tool(title, event_evidence),
    }
