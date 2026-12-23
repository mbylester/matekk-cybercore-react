"""Attack and benign checks for the rules enabled by default in production.

Records use the shape Fluent Bit sends: raw auth.log and audit.log lines, and
Windows events whose details are only in the rendered message text. Every check
runs the real engine with the production defaults and no database overrides.
"""
import pytest

from app.ingestion.normalization import normalize_event
from app.models.detection import Batch
from app.repositories import rule_repository
from app.rules.rule_lifecycle import default_enabled, rule_statuses
from app.services import detection_engine

START = 1_800_000_000
ATTACKER = "203.0.113.7"
SYSTEM32 = "C:\\Windows\\System32\\"
LOGIN_RULES = {1001, 1002, 1003, 1100, 1201, 2002, 5148, 6025}
APPROVED_RULES = LOGIN_RULES | {
    4201, 4202, 4306, 5170, 5611, 5678, 5682, 5741, 6001, 6018,
    5613, 5614, 5637, 5671, 5672, 5673, 6024,
}


def _linux(channel, line, offset=0):
    record = {
        "timestamp": START + offset, "log": line, "source": "log",
        "platform": "linux", "channel": channel,
    }
    if channel == "linux-auth":
        record["source_type"] = "syslog"
    return record


def _sshd(message, offset=0):
    return _linux(
        "linux-auth", f"Dec 23 10:00:{offset % 60:02d} web1 sshd[{900 + offset}]: {message}", offset
    )


def _ssh_failures(count, user="root", source=ATTACKER):
    return [
        _sshd(f"Failed password for {user} from {source} port 4000 ssh2", offset)
        for offset in range(count)
    ]


def _sudo(message):
    return _linux("linux-auth", f"Dec 23 10:00:00 web1 sudo: {message}")


def _exec(*argv):
    args = " ".join(f'a{index}="{value}"' for index, value in enumerate(argv))
    return _linux(
        "linux-auditd", f"type=EXECVE msg=audit({START}.001:100): argc={len(argv)} {args}"
    )


def _windows(event_id, message, channel="Security", offset=0):
    return {
        "timestamp": START + offset, "EventID": str(event_id), "Channel": channel,
        "Computer": "PC1", "platform": "windows", "source": "log",
        "message": message.replace("\n", "\r\n"),
    }


def _logon(event_id, user, source=ATTACKER, logon_type=3, offset=0):
    return _windows(event_id, (
        "Logon event.\n\nSubject:\n\tSecurity ID:\t\tS-1-0-0\n\tAccount Name:\t\t-\n\n"
        f"Logon Information:\n\tLogon Type:\t\t{logon_type}\n\n"
        f"New Logon:\n\tSecurity ID:\t\tS-1-5-21-3\n\tAccount Name:\t\t{user}\n"
        "\tAccount Domain:\t\tLAB\n\nNetwork Information:\n\tWorkstation Name:\tPC2\n"
        f"\tSource Network Address:\t{source}\n\tSource Port:\t\t0\n"
    ), offset=offset)


def _logon_failures(count, user="administrator", **options):
    return [_logon(4625, user, offset=offset, **options) for offset in range(count)]


def _account_event(event_id, title, details=""):
    return _windows(event_id, (
        f"{title}\n\nSubject:\n\tSecurity ID:\t\tS-1-5-21-1\n\tAccount Name:\t\tbob\n"
        f"\tAccount Domain:\t\tLAB\n\tLogon ID:\t\t0x1\n\n{details}"
    ))


def _group_add(sid, name):
    return _account_event(4732, "A member was added to a security-enabled local group.", (
        "Member:\n\tSecurity ID:\t\tS-1-5-21-9\n\tAccount Name:\t\t-\n\n"
        f"Group:\n\tSecurity ID:\t\t{sid}\n\tGroup Name:\t\t{name}\n\tGroup Domain:\t\tBuiltin\n"
    ))


def _process(image, command, parent=SYSTEM32 + "cmd.exe"):
    return _windows(1, (
        f"Process Create:\nRuleName: -\nProcessId: 100\nImage: {image}\n"
        f"CommandLine: {command}\nUser: LAB\\bob\nParentImage: {parent}\n"
    ), channel="Microsoft-Windows-Sysmon/Operational")


def _defender(event_id, message):
    return _windows(event_id, message, channel="Microsoft-Windows-Windows Defender/Operational")


NEW_ACCOUNT = "New Account:\n\tSecurity ID:\t\tS-1-5-21-9\n\tAccount Name:\t\tevil\n"
IIS = SYSTEM32 + "inetsrv\\w3wp.exe"

ATTACKS = {
    1001: _ssh_failures(1),
    1002: [_sshd(f"Invalid user oracle from {ATTACKER} port 4000")],
    1003: [_sshd(f"Accepted password for root from {ATTACKER} port 4000 ssh2")],
    1100: _ssh_failures(40),
    1201: [*_logon_failures(6, "bob"), _logon(4624, "bob", offset=7)],
    2002: [_sudo("pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 user=bob")],
    5148: [_logon(4625, f"user{index}", offset=index) for index in range(6)],
    6025: _logon_failures(12),
    4201: [_account_event(4720, "A user account was created.", NEW_ACCOUNT)],
    4202: [_group_add("S-1-5-32-544", "Administrators")],
    4306: [_account_event(1102, "The audit log was cleared.")],
    5170: [_account_event(4719, "System audit policy was changed.",
                          "Audit Policy Change:\n\tSubcategory:\t\tLogon\n\tChanges:\t\tSuccess removed\n")],
    5611: [_process(SYSTEM32 + "netsh.exe", "netsh advfirewall set allprofiles state off")],
    5682: [_process(SYSTEM32 + "wevtutil.exe", "wevtutil sl Security /e:false")],
    5678: [_exec("sh", "-c", "echo ssh-ed25519 AAAA >> /root/.ssh/authorized_keys")],
    5741: [_exec("truncate", "-s", "0", "/var/log/auth.log")],
    6001: [_linux("linux-auditd", f"type=ADD_USER msg=audit({START}.001:100): pid=1 uid=0 "
                  "msg='op=adding user id=1001 exe=\"/usr/sbin/useradd\" res=success'")],
    6018: [_exec("systemctl", "stop", "auditd")],
    5613: [_process(SYSTEM32 + "reg.exe", "reg save HKLM\\SECURITY C:\\Temp\\s.hiv")],
    5614: [_process("C:\\Temp\\m.exe", 'm.exe "privilege::debug" "lsadump::cache" exit')],
    5637: [_process(SYSTEM32 + "cmd.exe", "cmd /c whoami", parent=IIS)],
    5671: [_process(SYSTEM32 + "vssadmin.exe", "vssadmin delete shadows /all /quiet")],
    5672: [_process(SYSTEM32 + "tscon.exe", "tscon 2 /dest:rdp-tcp#0")],
    5673: [_process("C:\\Temp\\m.exe", 'm.exe "lsadump::dcsync /user:krbtgt"')],
    6024: [_defender(1116, "Microsoft Defender Antivirus has detected malware.\n Name: EICAR\n")],
}

# Everyday look-alikes. Each must leave its rule quiet.
BENIGN = {
    1001: [_sshd("Accepted publickey for bob from 10.0.0.5 port 4000 ssh2")],
    1002: [_sshd("Accepted publickey for bob from 10.0.0.5 port 4000 ssh2")],
    1003: [_sshd("Accepted publickey for bob from 10.0.0.5 port 4000 ssh2")],
    # Two typos, then a successful login.
    1100: [*_ssh_failures(2, "bob", "10.0.0.5"),
           _sshd("Accepted password for bob from 10.0.0.5 port 4000 ssh2", 5)],
    1201: [*_logon_failures(3, "bob", source="10.0.0.5"),
           _logon(4624, "bob", source="10.0.0.5", offset=5)],
    2002: [_sudo("bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update")],
    5148: _logon_failures(4, "bob", source="10.0.0.5"),
    6025: _logon_failures(9, "bob", source="10.0.0.5"),
    4201: [_account_event(4722, "A user account was enabled.", NEW_ACCOUNT)],
    4202: [_group_add("S-1-5-32-545", "Users")],
    4306: [_account_event(4672, "Special privileges assigned to new logon.")],
    5170: [_process(SYSTEM32 + "auditpol.exe", "auditpol /get /category:*")],
    5611: [_process(SYSTEM32 + "netsh.exe", "netsh advfirewall show allprofiles"),
           _process(SYSTEM32 + "netsh.exe", "netsh advfirewall firewall add rule name=app dir=in action=allow")],
    5682: [_process(SYSTEM32 + "wevtutil.exe", "wevtutil qe Security /c:5"),
           _process(SYSTEM32 + "sc.exe", "sc query eventlog")],
    5678: [_exec("cat", "/root/.ssh/authorized_keys")],
    5741: [_exec("tail", "-n", "20", "/var/log/auth.log"),
           _exec("logrotate", "/etc/logrotate.conf")],
    6001: [_linux("linux-auditd", f"type=USER_LOGIN msg=audit({START}.001:100): op=login acct=\"bob\" res=success")],
    6018: [_exec("systemctl", "status", "auditd"), _exec("systemctl", "restart", "nginx")],
    5613: [_process(SYSTEM32 + "reg.exe", "reg export HKCU\\Software\\App C:\\Temp\\app.reg")],
    5614: [_process(SYSTEM32 + "ipconfig.exe", "ipconfig /displaydns")],
    5637: [_process(IIS, "w3wp.exe -ap DefaultAppPool", parent=SYSTEM32 + "svchost.exe"),
           _process(SYSTEM32 + "cmd.exe", "cmd /c dir", parent="C:\\Windows\\explorer.exe")],
    5671: [_process(SYSTEM32 + "vssadmin.exe", "vssadmin list shadows"),
           _process(SYSTEM32 + "wbadmin.exe", "wbadmin get versions"),
           _process(SYSTEM32 + "bcdedit.exe", "bcdedit /enum")],
    5672: [_process(SYSTEM32 + "query.exe", "query session")],
    5673: [_process(SYSTEM32 + "repadmin.exe", "repadmin /replsummary")],
    6024: [_defender(1001, "Microsoft Defender Antivirus scan has finished.\n")],
}


@pytest.fixture(autouse=True)
def production_defaults(monkeypatch):
    monkeypatch.setenv("DETECTION_ENVIRONMENT", "prod")
    monkeypatch.setattr(rule_repository, "get_states", lambda _environment=None: {})
    monkeypatch.setattr(rule_repository, "_enabled_cache", {})
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])


def _fired(records):
    alerts = []
    for index, record in enumerate(records):
        normalized = normalize_event(record, hostname="host-1", raw_event=record)
        batch = Batch(agent_id="agent-1", hostname="host-1", events=[normalized])
        detection_engine.analyze(
            batch, batch.events[0], alert_sink=lambda *args: alerts.append(args[3]),
            idempotency_key=f"event-{index}",
        )
    return set(alerts)


def test_only_approved_rules_are_enabled_by_default_in_prod():
    enabled = {rule_id for rule_id in rule_statuses() if default_enabled(rule_id, "prod")}
    assert enabled == APPROVED_RULES | {9301}
    assert set(ATTACKS) == set(BENIGN) == APPROVED_RULES


@pytest.mark.parametrize("rule_id", sorted(APPROVED_RULES))
def test_prod_rule_fires_on_its_attack(rule_id):
    assert rule_id in _fired(ATTACKS[rule_id])


@pytest.mark.parametrize("rule_id", sorted(APPROVED_RULES))
def test_prod_rules_stay_quiet_on_benign_activity(rule_id):
    # A single mistyped SSH password raises the low-severity rule 1001 by design.
    expected = {1001} if rule_id == 1100 else set()
    assert _fired(BENIGN[rule_id]) == expected


def test_windows_failures_without_a_remote_address_are_not_brute_force():
    assert 6025 not in _fired(_logon_failures(20, source="-"))
    assert 6025 not in _fired(_logon_failures(20, source="127.0.0.1"))


def test_a_locked_out_console_user_is_not_brute_force():
    assert _fired(_logon_failures(20, "bob", source="10.0.0.5", logon_type=2)) == set()
