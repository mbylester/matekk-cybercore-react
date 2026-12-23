"""SSH key and PAM login failures, counted once per real attempt."""
import pytest

from app.ingestion.detection_pass import collect_batch_alerts
from app.ingestion.normalization import normalize_event
from app.models.database_models import DetectionAlert
from app.models.detection import Batch
from app.repositories import database, rule_repository
from app.services import detection_engine

from test_alert_flood import new_store  # noqa: F401

START = 1_800_000_000
ATTACKER = "203.0.113.7"
SSH_PASSWORD, SSH_INVALID, BRUTE_FORCE, SSH_KEY, PAM_LOGIN = 1001, 1002, 1100, 6122, 6123


@pytest.fixture(autouse=True)
def enabled_rules(monkeypatch):
    monkeypatch.setenv("DETECTION_ENVIRONMENT", "test")
    monkeypatch.setattr(rule_repository, "get_states", lambda _environment=None: {})
    monkeypatch.setattr(rule_repository, "_enabled_cache", {})
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])


def _record(line, offset=0, channel="linux-auth", **extra):
    return {
        "timestamp": START + offset, "log": line, "source": "log", "source_type": "syslog",
        "platform": "linux", "channel": channel, **extra,
    }


def _line(tag, message):
    return f"Dec 23 10:00:00 web1 {tag}: {message}"


def _alerts(records):
    events = [normalize_event(record, hostname="web1", raw_event=record) for record in records]
    batch = Batch(agent_id="agent-1", hostname="web1", events=events)
    tokens = [f"event-{index}" for index in range(len(events))]
    return collect_batch_alerts([batch], detection_engine.analyze, tokens)[1]


def _fired(records):
    return [alert["rule_id"] for alert in _alerts(records)]


def _password(pid, user="root", source=ATTACKER):
    return _line(f"sshd[{pid}]", f"Failed password for {user} from {source} port {pid} ssh2")


def _key(pid, user="root", source=ATTACKER):
    return _line(
        f"sshd[{pid}]",
        f"Failed publickey for {user} from {source} port {pid} ssh2: ED25519 SHA256:abc{pid}",
    )


def _pam(pid, source=ATTACKER, user="  user=root", tag="sshd"):
    return _line(f"{tag}[{pid}]", (
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
        f"ruser= rhost={source}{user}"
    ))


def _pam_more(pid, count, source=ATTACKER):
    return _line(f"sshd[{pid}]", (
        f"PAM {count} more authentication failure{'s' if count > 1 else ''}; logname= uid=0 "
        f"euid=0 tty=ssh ruser= rhost={source}  user=root"
    ))


def _repeated(pid, times, message):
    return _line(f"sshd[{pid}]", f"message repeated {times} times: [ {message}]")


def _accepted(pid, method="publickey", source="10.0.0.5"):
    return _line(f"sshd[{pid}]", f"Accepted {method} for bob from {source} port {pid} ssh2")


def _records(lines, **options):
    return [_record(line, offset, **options) for offset, line in enumerate(lines)]


@pytest.mark.parametrize("user, rule_id", [
    ("root", SSH_KEY),
    ("invalid user oracle", SSH_INVALID),  # The unknown-user rule comes first.
])
def test_a_failed_key_login_is_detected_with_its_source_and_user(user, rule_id):
    [alert] = _alerts([_record(_key(900, user))])
    assert (alert["rule_id"], alert["source_ip"]) == (rule_id, ATTACKER)
    assert alert["user_name"] == user.split()[-1]


def test_failed_keys_on_four_connections_are_not_brute_force():
    assert BRUTE_FORCE not in _fired(_records([_key(pid) for pid in range(4)]))


def test_failed_keys_on_the_fifth_connection_raise_brute_force():
    assert _fired(_records([_key(pid) for pid in range(5)])).count(BRUTE_FORCE) == 1


def test_one_client_offering_many_keys_is_one_attempt():
    assert BRUTE_FORCE not in _fired(_records([_key(900) for _ in range(12)]))


def test_automation_whose_second_key_works_is_not_brute_force():
    lines = [
        line for pid in range(20)
        for line in (_key(pid, "bob", "10.0.0.5"), _accepted(pid))
    ]
    assert BRUTE_FORCE not in _fired(_records(lines))


@pytest.mark.parametrize("line, user, source", [
    (_line("su[77]", "pam_unix(su:auth): authentication failure; logname=bob uid=1000 euid=0 "
           "tty=pts/0 ruser=bob rhost=  user=root"), "root", None),
    (_line("login[77]", "pam_unix(login:auth): authentication failure; logname=LOGIN uid=0 "
           "euid=0 tty=/dev/tty1 ruser= rhost=  user=root"), "root", None),
    (_line("vsftpd[77]", "pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 "
           "tty=ftp ruser=admin rhost=203.0.113.7"), None, ATTACKER),
])
def test_pam_failures_outside_ssh_are_detected(line, user, source):
    [alert] = _alerts([_record(line)])
    assert (alert["rule_id"], alert["user_name"], alert["source_ip"]) == (PAM_LOGIN, user, source)


def test_a_sudo_failure_stays_with_the_sudo_rule():
    line = _line("sudo", "pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 "
                 "euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob")
    assert _fired([_record(line)]) == [2002]


@pytest.mark.parametrize("line", [
    _line("su[77]", "pam_unix(su:session): session opened for user root by bob(uid=1000)"),
    _line("sshd[77]", "pam_unix(sshd:session): session closed for user bob"),
    _line("CRON[77]", "pam_unix(cron:session): session opened for user root by (uid=0)"),
    _line("sshd[77]", "pam_sss(sshd:auth): authentication success; logname= uid=0 euid=0 "
          "tty=ssh ruser= rhost=10.0.0.5 user=bob"),
])
def test_normal_pam_activity_is_quiet(line):
    assert _fired([_record(line)]) == []


@pytest.mark.parametrize("logins, brute_force", [(4, 0), (5, 1), (9, 1)])
def test_ssh_logins_reported_by_both_pam_and_sshd_count_once(logins, brute_force):
    lines = [line for pid in range(logins) for line in (_pam(pid), _password(pid))]
    fired = _fired(_records(lines))
    assert fired.count(SSH_PASSWORD) == logins
    assert fired.count(BRUTE_FORCE) == brute_force
    assert len(fired) == logins + brute_force


def test_an_unknown_username_counts_once_per_password():
    lines = [
        line for pid in range(4) for line in (
            _line(f"sshd[{pid}]", f"Invalid user oracle from {ATTACKER} port {pid}"),
            _pam(pid, user=""),
            _password(pid, "invalid user oracle"),
        )
    ]
    assert BRUTE_FORCE not in _fired(_records(lines))


def test_the_same_line_from_auth_log_and_the_journal_counts_once():
    records = []
    for pid in range(4):
        message = _password(pid).split("]: ", 1)[1]
        records += [
            _record(_password(pid), pid),
            {**_record(None, pid, channel="linux-journal"), "message": message,
             "SYSLOG_IDENTIFIER": "sshd", "_PID": str(pid)},
        ]
    records = [{key: value for key, value in r.items() if value is not None} for r in records]
    assert BRUTE_FORCE not in _fired(records)


def test_pam_alone_reveals_brute_force():
    assert _fired(_records([_pam(pid) for pid in range(5)])) == [BRUTE_FORCE]


def test_a_full_connection_raises_one_brute_force_alert():
    """OpenSSH allows six tries, then PAM sums up the last five."""
    message = f"Failed password for root from {ATTACKER} port 900 ssh2"
    fired = _fired(_records([
        _pam(900), _password(900), _repeated(900, 5, message), _pam_more(900, 5),
    ]))
    assert fired.count(BRUTE_FORCE) == 1


def test_an_attack_that_continues_raises_brute_force_again():
    assert _fired(_records([_password(pid) for pid in range(10)])).count(BRUTE_FORCE) == 2


def test_repeated_messages_count_every_repeat():
    message = f"Failed password for root from {ATTACKER} port 900 ssh2"
    alerts = _alerts(_records([_password(900), _repeated(900, 4, message)]))
    assert [alert["rule_id"] for alert in alerts] == [SSH_PASSWORD, SSH_PASSWORD, BRUTE_FORCE]
    assert alerts[-1]["log"].startswith("5 failed logins")


def test_fewer_repeats_than_the_threshold_are_quiet():
    message = "Failed password for bob from 10.0.0.5 port 900 ssh2"
    lines = [_password(900, "bob", "10.0.0.5"), _repeated(900, 2, message), _accepted(900, "password")]
    assert BRUTE_FORCE not in _fired(_records(lines))


def test_a_username_cannot_fake_a_repeat_count():
    fake = "message repeated 99 times: [ x"
    lines = [
        _line("sshd[1]", f"Invalid user {fake} from {ATTACKER} port 1"),
        _line("sshd[2]", f"Invalid user oracle from {ATTACKER} port 2 {fake}"),
    ]
    assert BRUTE_FORCE not in _fired(_records(lines))


def test_a_redelivered_repeat_is_counted_once():
    message = f"Failed password for root from {ATTACKER} port 900 ssh2"
    record = _record(_repeated(900, 3, message))
    event = normalize_event(record, hostname="web1", raw_event=record)
    batch = Batch(agent_id="agent-1", hostname="web1", events=[event])
    for _ in range(3):
        _, alerts = collect_batch_alerts([batch], detection_engine.analyze, ["same-event"])
        assert [alert["rule_id"] for alert in alerts] == [SSH_PASSWORD]


def test_the_alert_records_every_repeat_as_an_occurrence(new_store):  # noqa: F811
    store = new_store()
    message = f"Failed password for root from {ATTACKER} port 900 ssh2"
    alerts = _alerts(_records([_password(900), _repeated(900, 3, message)]))
    assert database.persist_queue_message("m1", "agent-1", "web1", [], alerts)
    more = _alerts([_record(_repeated(901, 2, message), 5)])
    assert database.persist_queue_message("m2", "agent-1", "web1", [], more)
    with store() as session:
        alert = session.query(DetectionAlert).filter_by(rule_id=SSH_PASSWORD).one()
        assert alert.occurrence_count == 6


def _seed_old_counters(monkeypatch, count):
    """Leave failures in the window in the format used before connections were tracked."""
    state = detection_engine.correlation_engine.state
    update_window = state.update_window

    def old_format(*args, **kwargs):
        args = (*args[:5], {"event_id": args[4]})
        kwargs.pop("count_items")
        return update_window(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(state, "update_window", old_format)
        assert BRUTE_FORCE not in _fired(
            [_record(_password(800 + index), index) for index in range(count)]
        )


@pytest.mark.parametrize("old, new, expected", [(3, 1, 0), (3, 2, 1), (4, 1, 1), (3, 6, 1), (3, 7, 2)])
def test_failures_counted_before_an_upgrade_still_count_once_each(monkeypatch, old, new, expected):
    _seed_old_counters(monkeypatch, old)
    records = [_record(_password(900 + index), old + index) for index in range(new)]
    events = [normalize_event(record, hostname="web1", raw_event=record) for record in records]
    batch = Batch(agent_id="agent-1", hostname="web1", events=events)
    tokens = [f"after-upgrade-{index}" for index in range(new)]
    alerts = collect_batch_alerts([batch], detection_engine.analyze, tokens)[1]
    assert [alert["rule_id"] for alert in alerts].count(BRUTE_FORCE) == expected
