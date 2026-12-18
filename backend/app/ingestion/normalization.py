import ipaddress
import re
import time
from datetime import datetime, timezone
from typing import Any

from .source_parsers import (
    parse_firewall_record,
    parse_auditd_execve,
    is_auditd_record,
    parse_suricata_record,
    parse_syslog_record,
    parse_web_access_record,
    parse_zeek_record,
)

SYSMON_FIELD_PATTERN = re.compile(r"^([^:\r\n]+):[ \t]*(.*)$", re.MULTILINE)
NORMALIZER_VERSION = "1.2.0"
STRUCTURED_EVENT_METADATA = {
    "source", "source_type", "event_time", "ts", "timestamp", "time",
    "log", "message", "hostname", "host", "event_id", "EventID",
    "user", "User", "src_ip", "source_ip", "SourceIp", "dst_ip",
    "destination_ip", "DestinationIp", "host_ip", "action", "fields", "parser_name",
    "parser_version", "raw_event", "alert_eligible", "firewall_action_class",
}


_WIN_GROUP_MEMBER_EVENTS = {
    "4728", "4729", "4732", "4733", "4746", "4747", "4751", "4752", "4756", "4757", "4761", "4762",
}


def parse_sysmon_message(message: str) -> dict[str, str]:
    """Parse Sysmon's ``Key: Value`` message block into fields."""
    if not message:
        return {}
    return {
        key.strip(): value.strip() for key, value in SYSMON_FIELD_PATTERN.findall(message)
    }


def _extract_windows_group_fields(message: str) -> dict[str, str]:
    """Extract Member/Group fields from Windows Security group membership events.

    These messages repeat keys like Security ID and Account Name across Subject,
    Member, and Group sections; flat parsing keeps the last value and loses
    TargetSid/MemberName needed by detections.
    """
    section_pattern = re.compile(
        r"^(Member|Group|New Group):\s*$\n(?P<body>(?:^[ \t].*$\n?)*)",
        re.MULTILINE,
    )
    fields: dict[str, str] = {}
    for match in section_pattern.finditer(message or ""):
        section = match.group(1)
        body = match.group("body")
        section_fields = {
            key.strip(): value.strip()
            for key, value in SYSMON_FIELD_PATTERN.findall(body)
        }
        if section == "Member":
            member_name = _first_value(
                section_fields.get("Account Name"), section_fields.get("Security ID")
            )
            if str(member_name or "").strip() in {"", "-"}:
                member_name = section_fields.get("Security ID")
            if member_name and str(member_name).strip() not in {"", "-"}:
                fields["MemberName"] = str(member_name).strip()
            member_sid = section_fields.get("Security ID")
            if member_sid and str(member_sid).strip() not in {"", "-"}:
                fields["MemberSid"] = str(member_sid).strip()
        elif section in {"Group", "New Group"}:
            target_sid = section_fields.get("Security ID")
            if target_sid and target_sid != "-":
                fields["TargetSid"] = str(target_sid)
            group_name = section_fields.get("Group Name")
            if group_name and group_name != "-":
                fields["TargetUserName"] = str(group_name)
    return fields


def _first_value(*values: Any) -> Any:
    return next((value for value in values if value not in (None, "")), None)


def _replace_nul_characters(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "\uFFFD")
    if isinstance(value, dict):
        return {
            _replace_nul_characters(key): _replace_nul_characters(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_replace_nul_characters(item) for item in value]
    return value


def _event_data_fields(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, list):
        return {
            str(item["Name"]): item["Value"]
            for item in value
            if isinstance(item, dict) and item.get("Name") is not None
        }
    return {}


def _canonicalize_event_fields(fields: dict[str, Any]) -> dict[str, Any]:
    aliases = {
        "logon type": "LogonType",
        "ipaddress": "IpAddress",
        "source network address": "IpAddress",
        "source ip address": "SourceIp",
        "sourceip": "SourceIp",
        "source ip": "SourceIp",
        "source-ip": "SourceIp",
        "src-ip": "SourceIp",
        "sourceaddress": "SourceIp",
        "source address": "SourceIp",
        "sourceipaddress": "SourceIp",
        "source-ip-address": "SourceIp",
        "clientip": "SourceIp",
        "client ip": "SourceIp",
        "client-ip": "SourceIp",
        "client_addr": "SourceIp",
        "clientaddress": "SourceIp",
        "client address": "SourceIp",
        "client-address": "SourceIp",
        "remoteip": "SourceIp",
        "remote ip": "SourceIp",
        "remote-ip": "SourceIp",
        "remote_addr": "SourceIp",
        "remoteaddress": "SourceIp",
        "remote address": "SourceIp",
        "remote-address": "SourceIp",
        "source address": "SourceIp",
        "destinationip": "DestinationIp",
        "destinationaddress": "DestinationIp",
        "destination address": "DestinationIp",
        "destination ip": "DestinationIp",
        "destination-ip": "DestinationIp",
        "destination-address": "DestinationIp",
        "destinationnetworkaddress": "DestinationIp",
        "destaddress": "DestinationIp",
        "dest address": "DestinationIp",
        "dest_ip": "DestinationIp",
        "dest-ip": "DestinationIp",
        "targetip": "DestinationIp",
        "target ip": "DestinationIp",
        "destinationport": "DestinationPort",
        "destination port": "DestinationPort",
        "destport": "DestinationPort",
        "dest port": "DestinationPort",
        "sourceport": "SourcePort",
        "source port": "SourcePort",
        "application name": "Application",
        "process id": "ProcessId",
        "targetusername": "TargetUserName",
        # Windows Security messages (e.g. 4720/4624) expose the account as
        # "Account Name" in the rendered message rather than "TargetUserName".
        "account name": "TargetUserName",
        "sam account name": "TargetUserName",
        "target sid": "TargetSid",
        "targetgroupsid": "TargetGroupSID",
        "newprocessname": "Image",
        "parentprocessname": "ParentImage",
    }
    canonical = dict(fields)
    for key, value in fields.items():
        target = aliases.get(key.casefold())
        if target and target not in canonical:
            canonical[target] = value
    return canonical


def _platform(rec: dict[str, Any], channel: Any) -> str | None:
    value = rec.get("platform")
    if isinstance(value, str) and value.strip():
        return value.strip().casefold()
    source_type = str(
        _first_value(rec.get("source_type"), rec.get("source")) or ""
    ).casefold()
    if source_type in {
        "web_server", "web-server", "apache", "nginx", "http_access",
        "dns", "email", "firewall", "fw", "windows_firewall",
        "network_inventory", "suricata", "suricata_alert", "suricata_flow",
        "zeek", "yara", "aws_cloudtrail", "m365_audit",
    }:
        return "generic"
    if rec.get("class_uid") == 3002:
        return "windows"
    if isinstance(channel, str) and (
        channel.casefold() in {"security", "system"}
        or channel.casefold().startswith("microsoft-windows-")
    ):
        return "windows"
    if isinstance(channel, str) and channel.casefold().startswith("linux-"):
        return "linux"
    return None


def _normalize_timestamp(value: Any) -> float:
    if value is None:
        return time.time()
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
    return float(value)


def _firewall_action_class(value: Any) -> str:
    action = str(value or "").strip().casefold()
    if action in {"allow", "allowed", "accept", "accepted", "permit", "permitted"}:
        return "allowed"
    if action in {"block", "blocked", "deny", "denied", "drop", "dropped", "reject", "rejected"}:
        return "blocked"
    return "unknown"


def _non_unicast_or_loopback(value: Any) -> bool:
    if value in (None, ""):
        return False
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return (
        address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or str(address) == "255.255.255.255"
    )


def _normalized_record(
    rec: dict[str, Any],
    *,
    source: str,
    parser_name: str,
    hostname: str | None,
    event_id: str | int | None,
    message: str,
    raw_payload: dict[str, Any],
    source_type: str | None = None,
    event_time_override: Any = None,
    fields: dict[str, Any] | None = None,
    **event_fields: Any,
) -> dict[str, Any]:
    """Build the normalized envelope with a PostgreSQL-safe raw input copy."""
    fields = _canonicalize_event_fields(fields or {})
    channel = _first_value(
        rec.get("Channel"), rec.get("channel"), fields.get("Channel")
    )
    fields.setdefault("EventID", str(event_id) if event_id is not None else "")
    if channel:
        fields.setdefault("Channel", channel)
    system = rec.get("System")
    time_created = system.get("TimeCreated") if isinstance(system, dict) else None
    system_time = (
        time_created.get("SystemTime") if isinstance(time_created, dict) else None
    )
    timestamp = _normalize_timestamp(
        _first_value(
            event_time_override,
            rec.get("event_time"),
            rec.get("ts"),
            rec.get("timestamp"),
            rec.get("time"),
            system_time,
        )
    )
    event_time = (
        datetime.fromtimestamp(timestamp, timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )
    platform = _platform(rec, channel)
    user = rec.get("user")
    if isinstance(user, dict):
        user = user.get("name")
    src_endpoint = rec.get("src_endpoint")
    if not isinstance(src_endpoint, dict):
        src_endpoint = {}
    logon_type = _first_value(rec.get("logon_type"), fields.get("LogonType"))

    normalized = {
        "source": source,
        "source_type": source_type or source,
        "event_time": event_time if platform == "windows" else timestamp,
        "ts": timestamp,
        "ingest_time": datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z"),
        "log": message,
        "level": str(
            _first_value(rec.get("level"), rec.get("Level"), fields.get("Level")) or ""
        ),
        "hostname": _first_value(
            hostname,
            rec.get("hostname"),
            rec.get("host"),
            rec.get("Computer"),
            rec.get("computer"),
            fields.get("Computer"),
            fields.get("computer"),
        ),
        "host_ip": _first_value(
            rec.get("host_ip"), rec.get("hostIp"), rec.get("agent_ip"),
            rec.get("local_ip"), fields.get("HostIp"), fields.get("HostIP"),
        ),
        "event_id": str(event_id) if event_id is not None else None,
        "channel": channel,
        "platform": platform,
        "synthetic": bool(rec.get("synthetic", False)),
        "fields": fields,
        "user": _first_value(fields.get("User"), user, rec.get("User")),
        "logon_type": str(logon_type) if logon_type is not None else None,
        "ip_address": _first_value(
            rec.get("ip_address"),
            rec.get("source_ip"),
            rec.get("source_ip_address"),
            rec.get("source-ip"),
            rec.get("source-ip-address"),
            rec.get("src-ip"),
            rec.get("source_address"),
            rec.get("client_ip"),
            rec.get("client_addr"),
            rec.get("client-address"),
            rec.get("remote_ip"),
            rec.get("remote_addr"),
            rec.get("remote-address"),
            src_endpoint.get("ip"),
            fields.get("IpAddress"),
            fields.get("SourceNetworkAddress"),
            fields.get("SourceIp"),
            fields.get("SourceAddress"),
            fields.get("ClientIp"),
            fields.get("ClientAddress"),
            fields.get("RemoteIp"),
            fields.get("RemoteAddress"),
        ),
        "target_user_name": _first_value(
            rec.get("target_user_name"),
            fields.get("TargetUserName"),
            user,
        ),
        "src_ip": _first_value(
            fields.get("SourceIp"),
            fields.get("SourceAddress"),
            fields.get("ClientIp"),
            fields.get("ClientAddress"),
            fields.get("RemoteIp"),
            fields.get("RemoteAddress"),
            rec.get("src_ip"),
            fields.get("src_ip"), fields.get("source_ip"),
            rec.get("source_ip"),
            rec.get("SourceIp"),
            rec.get("source_ip_address"),
            rec.get("source-ip"),
            rec.get("source-ip-address"),
            rec.get("src-ip"),
            rec.get("source_address"),
            rec.get("client_ip"),
            rec.get("client_addr"),
            rec.get("client-address"),
            rec.get("remote_ip"),
            rec.get("remote_addr"),
            rec.get("remote-address"),
            src_endpoint.get("ip"),
            fields.get("IpAddress"),
            fields.get("SourceNetworkAddress"),
        ),
        "dst_ip": _first_value(
            fields.get("DestinationIp"), fields.get("DestinationAddress"),
            fields.get("DestinationNetworkAddress"), fields.get("dst_ip"),
            fields.get("destination_ip"), fields.get("dest_ip"), fields.get("TargetIp"),
            rec.get("dst_ip"), rec.get("destination_ip"), rec.get("DestinationIp"),
            rec.get("destination_address"), rec.get("target_ip"),
        ),
        "action": _first_value(event_fields.get("action"), rec.get("action")),
        "parser_name": parser_name,
        "parser_version": NORMALIZER_VERSION,
        "raw_event": dict(raw_payload),
    }
    provider = _first_value(
        event_fields.get("provider"),
        rec.get("Provider"),
        rec.get("provider"),
        fields.get("Provider"),
        fields.get("provider"),
    )
    user_sid = _first_value(
        event_fields.get("user_sid"),
        rec.get("UserSid"),
        rec.get("user_sid"),
        fields.get("UserSid"),
        fields.get("user_sid"),
    )
    if provider is not None:
        normalized["provider"] = str(provider)
    if user_sid is not None:
        normalized["user_sid"] = str(user_sid)
    normalized.update(event_fields)
    dns = rec.get("dns")
    if isinstance(dns, dict) and str(dns.get("type") or "").casefold() == "response":
        normalized["alert_eligible"] = False
    if source_type == "firewall":
        normalized["firewall_action_class"] = _firewall_action_class(
            normalized.get("action")
        )
    if source_type == "firewall" or str(event_id or "") in {"5156", "5157"}:
        normalized["alert_eligible"] = not (
            _non_unicast_or_loopback(normalized.get("src_ip"))
            or _non_unicast_or_loopback(normalized.get("dst_ip"))
        )
    return _replace_nul_characters(normalized)


def normalize_event(
    rec: dict[str, Any],
    hostname: str | None = None,
    raw_event: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert a Fluent Bit record into the app's normalized event contract.

    ``hostname`` is supplied by the trusted HTTP header. The record is retained
    in ``raw_event`` so future parsers or investigations can inspect fields
    that this version does not normalize. NUL characters are replaced because
    PostgreSQL cannot return them as text from JSON fields.
    """
    raw_payload = raw_event if raw_event is not None else rec
    supplied_fields = rec.get("fields")
    supplied_fields = supplied_fields if isinstance(supplied_fields, dict) else {}
    event_id = _first_value(
        rec.get("EventID"),
        rec.get("event_id"),
        supplied_fields.get("EventID"),
        supplied_fields.get("event_id"),
    )
    if event_id is not None:
        event_id = str(event_id)

    message = str(_first_value(rec.get("Message"), rec.get("message"), rec.get("log")) or "")
    parsed_fields = parse_sysmon_message(message)
    event_data = _event_data_fields(
        _first_value(rec.get("EventData"), rec.get("event_data"))
    )
    fields = _canonicalize_event_fields(
        {**supplied_fields, **parsed_fields, **event_data}
    )
    channel = _first_value(
        rec.get("Channel"),
        rec.get("channel"),
        supplied_fields.get("Channel"),
        supplied_fields.get("channel"),
    )
    if event_id is not None:
        fields["EventID"] = event_id
    if channel:
        fields["Channel"] = channel
    if "EventData" in rec:
        fields["EventData"] = rec["EventData"]
    event_id_text = str(event_id) if event_id is not None else ""
    if event_id_text in _WIN_GROUP_MEMBER_EVENTS:
        for key, value in _extract_windows_group_fields(message).items():
            fields[key] = value
    if event_id_text in {"5152", "5157"}:
        direction = str(fields.get("Direction") or "").strip().casefold()
        if direction in {"%%14592", "inbound", "receive", "received"}:
            fields["Direction"] = "RECEIVE"
        elif direction in {"%%14593", "outbound", "send", "sent"}:
            fields["Direction"] = "SEND"

    # Sysmon Event ID 1: Process Create.
    if event_id_text == "1":
        process_id = fields.get("ProcessId")
        image = fields.get("Image")
        command_line = fields.get("CommandLine") or image
        return _normalized_record(
            rec,
            source="process",
            parser_name="sysmon",
            hostname=hostname,
            event_id=event_id,
            message=message or str(rec),
            raw_payload=raw_payload,
            fields=fields,
            process_name=image,
            command_line=command_line,
            pid=int(process_id) if process_id and process_id.isdigit() else None,
            parent_process_name=fields.get("ParentImage"),
            parent_process_id=fields.get("ParentProcessId"),
            user=fields.get("User"),
            action="create",
        )

    # Sysmon Event IDs 2, 11, 23, and 26 report file metadata/create/delete activity.
    change_types = {
        "2": "creation_time_changed",
        "11": "created",
        "23": "deleted",
        "26": "deleted",
    }
    if event_id_text in change_types:
        file_path = fields.get("TargetFilename")
        if file_path:
            change_type = change_types[event_id_text]
            return _normalized_record(
                rec,
                source="fim",
                parser_name="sysmon",
                hostname=hostname,
                event_id=event_id,
                message=f"{change_type}: {file_path}",
                raw_payload=raw_payload,
                fields=fields,
                file_path=file_path,
                change_type=change_type,
                action=change_type,
            )

    # Preserve structured records from the optional FIM/process JSONL inputs.
    input_source = str(_first_value(rec.get("source_type"), rec.get("source")) or "").lower()
    auditd_channel = "auditd" in str(
        _first_value(rec.get("channel"), rec.get("Channel"), fields.get("Channel")) or ""
    ).casefold()
    if (
        auditd_channel
        and input_source in {"", "log", "auditd", "linux-auditd"}
        and is_auditd_record(message)
    ):
        input_source = "auditd"
    if not input_source and str(rec.get("event_type") or "").casefold() in {
        "alert", "flow", "dns"
    } and any(key in rec for key in ("alert", "dns", "flow", "src_ip", "dest_ip")):
        input_source = "suricata"

    if input_source in {"syslog", "rfc3164", "rfc5424"}:
        parsed = parse_syslog_record(rec, message)
        return _normalized_record(
            rec,
            source="log",
            source_type="syslog",
            parser_name=parsed.pop("parser_name"),
            hostname=_first_value(hostname, parsed.pop("hostname", None)),
            event_id=_first_value(event_id, parsed.pop("syslog_message_id", None)),
            message=str(parsed.pop("message", message)),
            event_time_override=parsed.pop("event_time", None),
            raw_payload=raw_payload,
            fields=parsed,
            **parsed,
        )

    if input_source in {"auditd", "linux-auditd"}:
        parsed = parse_auditd_execve(message)
        if parsed is None:
            return _normalized_record(
                rec,
                source="log",
                source_type="log",
                parser_name="auditd_raw",
                hostname=hostname,
                event_id=event_id,
                message=message or str(rec),
                raw_payload=raw_payload,
                fields={"Channel": "linux-auditd", "Platform": "linux"},
            )
        return _normalized_record(
            rec,
            source="process",
            source_type="process",
            parser_name="auditd_execve",
            hostname=hostname,
            event_id=parsed.pop("event_id"),
            message=message,
            event_time_override=parsed.pop("event_time"),
            raw_payload=raw_payload,
            fields={
                "Channel": "linux-auditd",
                "Platform": "linux",
                "ProcessName": parsed.get("process_name"),
                "CommandLine": parsed.get("command_line"),
                "ProcessId": parsed.get("process_id"),
                "ParentProcessId": parsed.get("parent_process_id"),
                "AuditSerial": parsed.get("serial"),
                "Argv": parsed.get("argv"),
            },
            process_name=parsed.get("process_name"),
            command_line=parsed.get("command_line"),
            pid=int(parsed["process_id"])
            if isinstance(parsed.get("process_id"), str)
            and parsed["process_id"].isdigit()
            else None,
            parent_process_id=parsed.get("parent_process_id"),
            argv=parsed.get("argv"),
        )

    if input_source in {"suricata", "suricata_alert", "suricata_flow"}:
        parsed = parse_suricata_record(rec, message)
        return _normalized_record(
            rec,
            source="log",
            source_type=parsed.pop("source_type", "suricata"),
            parser_name=parsed.pop("parser_name"),
            hostname=_first_value(hostname, parsed.pop("hostname", None)),
            event_id=event_id,
            message=str(parsed.pop("message", message)),
            event_time_override=parsed.pop("event_time", None),
            raw_payload=raw_payload,
            fields=parsed,
            **parsed,
        )

    if input_source == "zeek":
        parsed = parse_zeek_record(rec, message)
        return _normalized_record(
            rec,
            source="log",
            source_type=parsed.pop("source_type", "zeek"),
            parser_name=parsed.pop("parser_name"),
            hostname=_first_value(hostname, parsed.pop("hostname", None)),
            event_id=event_id,
            message=str(parsed.pop("message", message)),
            event_time_override=parsed.pop("event_time", None),
            raw_payload=raw_payload,
            fields=parsed,
            **parsed,
        )

    if input_source in {"firewall", "fw", "windows_firewall"}:
        parsed = parse_firewall_record(rec, message)
        return _normalized_record(
            rec,
            source="log",
            source_type="firewall",
            parser_name=parsed.pop("parser_name"),
            hostname=_first_value(hostname, parsed.pop("hostname", None)),
            event_id=event_id,
            message=str(parsed.pop("message", message)),
            event_time_override=parsed.pop("event_time", None),
            raw_payload=raw_payload,
            fields=parsed,
            **parsed,
        )

    if input_source in {"web_server", "web-server", "apache", "nginx", "http_access"}:
        parsed = parse_web_access_record(rec, message)
        return _normalized_record(
            rec,
            source="log",
            source_type="web_server",
            parser_name=parsed.pop("parser_name"),
            hostname=_first_value(parsed.pop("hostname", None), hostname),
            event_id=event_id,
            message=str(parsed.pop("message", message)),
            event_time_override=parsed.pop("event_time", None),
            raw_payload=raw_payload,
            fields=parsed,
            **parsed,
        )

    source = rec.get("source")
    if source in {"fim", "process"}:
        structured_message = _first_value(
            rec.get("log"), rec.get("message"), rec.get("command_line"),
            rec.get("command"), rec.get("process_name"),
        )
        if not structured_message and source == "fim":
            change_type = rec.get("change_type")
            file_path = rec.get("file_path")
            if change_type and file_path:
                structured_message = f"{change_type}: {file_path}"

        return _normalized_record(
            rec,
            source=source,
            parser_name=f"fluentbit_{source}_jsonl",
            hostname=hostname,
            event_id=event_id,
            message=str(structured_message or ""),
            raw_payload=raw_payload,
            fields=rec,
            **{
                key: value
                for key, value in rec.items()
                if key not in STRUCTURED_EVENT_METADATA
            },
        )

    # Everything else is retained as a generic event-log record.
    generic_source = "process" if event_id_text == "4688" else source or "log"
    generic_source_type = rec.get("source_type")
    if event_id_text in {"5152", "5157"} and generic_source_type is None:
        generic_source_type = "firewall"
    if source in (None, "log") and generic_source_type in {
        "dns", "email", "firewall", "network_inventory", "suricata", "suricata_alert",
        "suricata_flow", "zeek", "yara", "aws_cloudtrail", "m365_audit",
    }:
        generic_source_type = str(generic_source_type)
    else:
        generic_source_type = None
    return _normalized_record(
        rec,
        source=generic_source,
        source_type=generic_source_type,
        parser_name="windows_eventlog" if event_id is not None else "fluentbit_generic",
        hostname=hostname,
        event_id=event_id,
        message=message or str(rec),
        raw_payload=raw_payload,
        fields=fields,
        process_name=_first_value(fields.get("Image"), fields.get("NewProcessName")),
        parent_process_name=_first_value(
            fields.get("ParentImage"), fields.get("ParentProcessName")
        ),
        command_line=fields.get("CommandLine"),
        user=_first_value(fields.get("User"), fields.get("SubjectUserName")),
        script_block_text=fields.get("ScriptBlockText"),
        script_block_id=fields.get("ScriptBlockId"),
    )
