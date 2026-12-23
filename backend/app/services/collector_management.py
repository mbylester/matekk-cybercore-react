"""Safe config and metrics operations for the supported Fluent Bit profiles."""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import ntpath
import os
import re
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any

import httpx
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

logger = logging.getLogger(__name__)


class CollectorManagementError(Exception):
    def __init__(self, status_code: int, code: str, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class CollectorSettings:
    profile: str
    repository_root: Path
    config_path: Path
    inputs_path: Path
    state_path: Path
    metrics_url: str
    reload_url: str
    restart_script: Path


def _settings_from_environment() -> CollectorSettings:
    repository_root = Path(__file__).resolve().parents[3]
    profile = os.getenv(
        "COLLECTOR_PROFILE", "windows" if os.name == "nt" else "linux"
    ).strip().lower()
    if profile not in {"windows", "linux"}:
        profile = "unconfigured"

    filename = "fluent-bit.yaml" if profile == "windows" else "fluent-bit-linux-docker.yaml"
    managed_filename = (
        "fluent-bit-managed-windows.yaml"
        if profile == "windows"
        else "managed-linux/fluent-bit-managed-linux.yaml"
    )
    config_path = Path(os.getenv(
        "COLLECTOR_CONFIG_PATH", str(repository_root / "collector" / filename)
    ))
    inputs_path = Path(os.getenv(
        "COLLECTOR_MANAGED_INPUTS_PATH",
        str(repository_root / "collector" / managed_filename),
    ))
    state_path = Path(os.getenv(
        "COLLECTOR_INPUTS_STATE_PATH",
        str(repository_root / "collector" / (
            "collector-inputs-windows.json"
            if profile == "windows"
            else "managed-linux/collector-inputs-linux.json"
        )),
    ))
    default_metrics_url = "http://127.0.0.1:2020/api/v1/metrics"
    metrics_url = os.getenv("COLLECTOR_METRICS_URL", default_metrics_url).strip()
    reload_url = os.getenv("COLLECTOR_RELOAD_URL", "").strip()
    if not reload_url and metrics_url:
        reload_url = metrics_url.rsplit("/api/v1/metrics", 1)[0] + "/api/v2/reload"

    return CollectorSettings(
        profile=profile,
        repository_root=repository_root,
        config_path=config_path,
        inputs_path=inputs_path,
        state_path=state_path,
        metrics_url=metrics_url,
        reload_url=reload_url,
        restart_script=repository_root / "collector" / "Restart-FluentBit.ps1",
    )


SETTINGS = _settings_from_environment()
RESTART_LOCK = threading.Lock()
RESTART_COOLDOWN_SECONDS = 60
# None until the first restart: time.monotonic() counts from boot, so 0.0 would
# rate limit every restart in the first minute after the host starts.
_last_restart_at: float | None = None
_last_heartbeat: datetime | None = None
_input_record_observations: dict[str, tuple[int, str]] = {}

WINDOWS_CHANNELS = frozenset({
    "Application",
    "Microsoft-Windows-CodeIntegrity/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Security",
    "Setup",
    "System",
    "Windows PowerShell",
})
TAG_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SHELL_META_PATTERN = re.compile(r"[;&|<>`$\r\n]")
WINDOWS_SHORT_NAME_PATTERN = re.compile(r"~[1-9][0-9]*(?:\.|$)", re.IGNORECASE)
WINDOWS_RESERVED_NAMES = frozenset({
    "AUX",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "CON",
    "CONIN$",
    "CONOUT$",
    "NUL",
    "PRN",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
})
SOURCE_TYPES = frozenset({
    "aws_cloudtrail",
    "dns",
    "email",
    "firewall",
    "m365_audit",
    "network_inventory",
    "suricata",
    "syslog",
    "web_server",
    "yara",
    "zeek",
})


def _yaml() -> YAML:
    parser = YAML(typ="safe")
    parser.default_flow_style = False
    return parser


def _load_yaml(path: Path) -> dict[str, Any]:
    try:
        contents = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CollectorManagementError(
            503, "collector_not_configured", f"Could not read collector configuration: {path.name}"
        ) from exc
    try:
        value = _yaml().load(contents)
    except (ValueError, YAMLError) as exc:
        raise CollectorManagementError(
            422, "collector_config_invalid", f"Collector configuration is not valid YAML: {path.name}"
        ) from exc
    if not isinstance(value, dict):
        raise CollectorManagementError(
            422, "collector_config_invalid", "Collector configuration must be a YAML object."
        )
    return value


def _yaml_text(value: dict[str, Any]) -> str:
    stream = StringIO()
    _yaml().dump(value, stream)
    return stream.getvalue()


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=f".{path.name}.", suffix=".tmp",
            dir=path.parent, delete=False,
        ) as temporary:
            temporary.write(data)
            temporary.flush()
            os.fsync(temporary.fileno())
            temporary_path = Path(temporary.name)
        os.replace(temporary_path, path)
    except OSError:
        if temporary_path and temporary_path.exists():
            temporary_path.unlink()
        raise


def _configuration_ready() -> None:
    if SETTINGS.profile not in {"windows", "linux"}:
        raise CollectorManagementError(
            503, "collector_not_configured", "Set COLLECTOR_PROFILE to windows or linux."
        )
    if not SETTINGS.config_path.is_file() or not SETTINGS.inputs_path.is_file():
        raise CollectorManagementError(
            503,
            "collector_not_configured",
            "The Fluent Bit config or its managed-input include is not available to the API.",
        )
def _record_from_config(config: dict[str, Any]) -> dict[str, Any]:
    plugin = str(config.get("name") or "").strip().lower()
    tag = str(config.get("tag") or "").strip()
    if plugin not in {"tail", "winlog", "winevtlog", "systemd"} or not tag:
        raise CollectorManagementError(
            422, "collector_config_invalid", "An input is missing a supported plugin name or tag."
        )
    return {
        "id": tag,
        "name": plugin,
        "type": plugin,
        "tag": tag,
        "path": config.get("path"),
        "channel": config.get("channels"),
        "parser": config.get("parser"),
        "enabled": True,
        "config": copy.deepcopy(config),
    }


def _read_managed_inputs() -> list[dict[str, Any]]:
    document = _load_yaml(SETTINGS.inputs_path)
    inputs = document.get("pipeline", {}).get("inputs", [])
    if not isinstance(inputs, list):
        raise CollectorManagementError(
            422, "collector_config_invalid", "Managed collector inputs must be a YAML list."
        )
    records = []
    seen_ids: set[str] = set()
    for item in inputs:
        if not isinstance(item, dict):
            raise CollectorManagementError(
                422, "collector_config_invalid", "Every managed collector input must be a YAML object."
            )
        record = _record_from_config(item)
        if record["id"] in seen_ids:
            signature = json.dumps(
                [record["name"], record["tag"], record["path"], record["channel"]],
                ensure_ascii=True,
                sort_keys=True,
            )
            suffix = hashlib.sha256(signature.encode()).hexdigest()[:8]
            record["id"] = f'{record["tag"]}:{record["name"]}:{suffix}'
        if record["id"] in seen_ids:
            raise CollectorManagementError(
                422, "collector_config_invalid", "Managed collector inputs contain duplicate IDs."
            )
        seen_ids.add(record["id"])
        records.append(record)
    return records


def _load_state() -> dict[str, Any]:
    _configuration_ready()
    try:
        state = json.loads(SETTINGS.state_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"inputs": _read_managed_inputs(), "pending_restart": False}
    except (OSError, json.JSONDecodeError) as exc:
        raise CollectorManagementError(
            503, "collector_config_invalid", "The persisted collector input state is unreadable."
        ) from exc
    if not isinstance(state, dict):
        raise CollectorManagementError(
            503, "collector_config_invalid", "The persisted collector input state is invalid."
        )
    inputs = state.get("inputs")
    if inputs is None:
        inputs = _read_managed_inputs()
    if not isinstance(inputs, list):
        raise CollectorManagementError(
            503, "collector_config_invalid", "The persisted collector input list is invalid."
        )
    return {
        "inputs": inputs,
        "pending_restart": bool(state.get("pending_restart", False)),
    }


def _profile_path_bases() -> list[Path]:
    if SETTINGS.profile == "windows":
        return [
            SETTINGS.config_path.parent / "data",
            Path(r"C:\Windows\System32\LogFiles\Firewall"),
        ]
    return [Path("/collector/data"), Path("/var/log/audit")]


def _validate_windows_tail_path(candidate: str, bases: list[str]) -> str:
    windows_path = candidate.replace("/", "\\")
    if windows_path.startswith(("\\\\?\\", "\\\\.\\")):
        raise CollectorManagementError(
            422, "invalid_input", "Windows device and extended-length paths are not allowed."
        )
    if any(ord(character) < 32 for character in windows_path) or '"' in windows_path:
        raise CollectorManagementError(
            422, "invalid_input", "The Windows path contains unsupported characters."
        )

    drive, tail = ntpath.splitdrive(windows_path)
    if not drive or not ntpath.isabs(windows_path):
        raise CollectorManagementError(
            422, "invalid_input", "Windows tail paths must be absolute drive or UNC paths."
        )
    if not drive.startswith("\\\\") and not re.fullmatch(r"[A-Za-z]:", drive):
        raise CollectorManagementError(
            422, "invalid_input", "The Windows path has an unsupported drive prefix."
        )

    components = [component for component in tail.split("\\") if component]
    if any(component in {".", ".."} for component in components):
        raise CollectorManagementError(
            422, "invalid_input", "Relative path components and traversal are not allowed."
        )
    for component in components:
        if component.endswith((".", " ")):
            raise CollectorManagementError(
                422, "invalid_input", "Windows path components cannot end in a dot or space."
            )
        if ":" in component:
            raise CollectorManagementError(
                422, "invalid_input", "Alternate data streams are not allowed in tail paths."
            )
        if WINDOWS_SHORT_NAME_PATTERN.search(component):
            raise CollectorManagementError(
                422, "invalid_input", "Windows 8.3 short-name paths are not allowed."
            )
        device_name = component.split(".", 1)[0].rstrip(" .").upper()
        if device_name in WINDOWS_RESERVED_NAMES:
            raise CollectorManagementError(
                422, "invalid_input", "Windows reserved device names are not allowed."
            )

    normalized = ntpath.normpath(windows_path)
    if re.fullmatch(r"[a-zA-Z]:", drive):
        normalized = drive[0].upper() + normalized[1:]
    candidate_for_comparison = normalized
    if os.name == "nt":
        candidate_for_comparison = str(Path(normalized).resolve(strict=False))
    permitted = False
    for base in bases:
        base_path = base.replace("/", "\\")
        if base_path.startswith(("\\\\?\\", "\\\\.\\")):
            continue
        normalized_base = ntpath.normpath(base_path)
        if os.name == "nt":
            normalized_base = str(Path(normalized_base).resolve(strict=False))
        try:
            common = ntpath.commonpath([candidate_for_comparison, normalized_base])
        except ValueError:
            continue
        if ntpath.normcase(common) == ntpath.normcase(normalized_base):
            permitted = True
            break
    if not permitted:
        raise CollectorManagementError(
            422,
            "invalid_input",
            "Tail paths must be within collector/data or the configured audit/firewall log directory.",
        )
    return normalized


def _validate_tail_path(value: str) -> str:
    raw_path_value = str(value or "")
    path_value = raw_path_value.strip()
    if not path_value:
        raise CollectorManagementError(422, "invalid_input", "A tail path is required.")
    if path_value != raw_path_value:
        raise CollectorManagementError(
            422, "invalid_input", "Tail paths cannot have leading or trailing whitespace."
        )
    if "${MATEKK_ROOT}" in path_value:
        path_value = path_value.replace("${MATEKK_ROOT}", str(SETTINGS.repository_root))
    if SHELL_META_PATTERN.search(path_value) or "$(" in path_value:
        raise CollectorManagementError(
            422, "invalid_input", "The path contains unsupported shell metacharacters."
        )

    candidates = path_value.split(",")
    validated_candidates = []
    for candidate in candidates:
        if candidate != candidate.strip():
            raise CollectorManagementError(
                422, "invalid_input", "Tail paths cannot have surrounding whitespace."
            )
        is_windows_path = bool(ntpath.splitdrive(candidate)[0]) or candidate.replace(
            "/", "\\"
        ).startswith("\\\\")
        if SETTINGS.profile == "windows" and (os.name == "nt" or is_windows_path):
            validated_candidates.append(
                _validate_windows_tail_path(
                    candidate,
                    [str(base) for base in _profile_path_bases()],
                )
            )
            continue
        if not candidate or ".." in Path(candidate).parts:
            raise CollectorManagementError(
                422, "invalid_input", "Relative paths and path traversal are not allowed."
            )
        resolved = Path(candidate).resolve(strict=False)
        if not resolved.is_absolute():
            raise CollectorManagementError(422, "invalid_input", "Tail paths must be absolute.")
        permitted = False
        for base in _profile_path_bases():
            resolved_base = base.resolve(strict=False)
            try:
                common = os.path.commonpath([str(resolved), str(resolved_base)])
            except ValueError:
                continue
            if os.path.normcase(common) == os.path.normcase(str(resolved_base)):
                permitted = True
                break
        if not permitted:
            raise CollectorManagementError(
                422,
                "invalid_input",
                "Tail paths must be within collector/data or the configured audit/firewall log directory.",
            )
        validated_candidates.append(str(resolved))
    return ",".join(validated_candidates)


def _available_parsers() -> list[str]:
    config = _load_yaml(SETTINGS.config_path)
    names = {"json"}
    for parser in config.get("parsers", []) or []:
        if isinstance(parser, dict) and parser.get("name"):
            names.add(str(parser["name"]))
    return sorted(names)


def _validate_create_input(body: dict[str, Any], inputs: list[dict[str, Any]]) -> dict[str, Any]:
    plugin = str(body.get("type") or "").strip().lower()
    tag = str(body.get("tag") or "").strip()
    allowed = {"tail", "winlog", "winevtlog"} if SETTINGS.profile == "windows" else {"tail", "systemd"}
    if plugin not in allowed:
        raise CollectorManagementError(
            422, "invalid_input", f"Input type must be one of: {', '.join(sorted(allowed))}."
        )
    if not TAG_PATTERN.fullmatch(tag):
        raise CollectorManagementError(
            422, "invalid_input", "Tag must start with a letter or number and contain only letters, numbers, '.', '_' or '-'."
        )
    if any(str(item.get("id", "")).casefold() == tag.casefold() for item in inputs):
        raise CollectorManagementError(409, "input_exists", "An input with this tag already exists.")

    source_type = body.get("source_type")
    if source_type and source_type not in SOURCE_TYPES:
        raise CollectorManagementError(
            422, "invalid_input", "The selected source type is not supported by event normalization."
        )
    parser_name = body.get("parser")
    if plugin == "tail":
        path = _validate_tail_path(body.get("path", ""))
        if parser_name and parser_name not in _available_parsers():
            raise CollectorManagementError(422, "invalid_input", "The selected parser is not configured.")
        config: dict[str, Any] = {
            "name": "tail",
            "tag": tag,
            "path": path,
            "refresh_interval": 2,
            "read_from_head": False,
            "db": f"collector-ui-{hashlib.sha256(tag.encode()).hexdigest()[:12]}.sqlite",
            "storage.type": "filesystem",
            "buffer_chunk_size": "64k",
            "buffer_max_size": "1M",
            "skip_long_lines": "on",
            "rotate_wait": 30,
            "db.locking": True,
            "mem_buf_limit": "50M",
        }
        if parser_name:
            config["parser"] = parser_name
    elif plugin in {"winlog", "winevtlog"}:
        channel = str(body.get("channel") or "").strip()
        if SETTINGS.profile != "windows" or channel not in WINDOWS_CHANNELS:
            raise CollectorManagementError(422, "invalid_input", "The selected Windows event channel is not allowed.")
        config = {
            "name": plugin,
            "tag": tag,
            "channels": channel,
            "interval_sec": 1,
            "db": f"collector-ui-{hashlib.sha256(tag.encode()).hexdigest()[:12]}.sqlite",
            "storage.type": "filesystem",
        }
        if plugin == "winevtlog":
            config["read_existing_events"] = False
    else:
        config = {
            "name": "systemd",
            "tag": tag,
            "read_from_tail": True,
            "db": f"collector-ui-{hashlib.sha256(tag.encode()).hexdigest()[:12]}.sqlite",
            "storage.type": "filesystem",
        }

    return {
        "id": tag,
        "name": plugin,
        "type": plugin,
        "tag": tag,
        "path": config.get("path"),
        "channel": config.get("channels"),
        "parser": config.get("parser"),
        "enabled": True,
        "source_type": source_type,
        "config": config,
    }


def _validate_candidate(path: Path, records: list[dict[str, Any]]) -> None:
    staged = _load_yaml(path)
    staged_inputs = staged.get("pipeline", {}).get("inputs")
    expected = [item["config"] for item in records if item.get("enabled")]
    if staged_inputs != expected:
        raise CollectorManagementError(
            422, "collector_config_invalid", "Generated collector inputs failed structural validation."
        )
    for item in records:
        config = item.get("config")
        if not isinstance(config, dict) or config.get("name") not in {
            "tail", "winlog", "winevtlog", "systemd"
        }:
            raise CollectorManagementError(
                422, "collector_config_invalid", "Generated collector input contains an unsupported plugin."
            )
    expected_filters = [
        {
            "name": "record_modifier",
            "match": item["tag"],
            "record": [f'source_type {item["source_type"]}'],
        }
        for item in records
        if item.get("enabled") and item.get("source_type")
    ]
    staged_filters = staged.get("pipeline", {}).get("filters", [])
    if staged_filters != expected_filters:
        raise CollectorManagementError(
            422, "collector_config_invalid", "Generated source-type filters failed structural validation."
        )
    _validate_main_config()
    _validate_with_fluent_bit_if_available(path)


def _validate_main_config() -> None:
    main_config = _load_yaml(SETTINGS.config_path)
    includes = main_config.get("includes", [])
    if not isinstance(includes, list) or not any(
        Path(str(include)).name == SETTINGS.inputs_path.name for include in includes
    ):
        raise CollectorManagementError(
            422, "collector_config_invalid", "The main Fluent Bit config does not include its managed-input file."
        )
    for include in includes:
        include_path = Path(str(include))
        if not include_path.is_absolute():
            include_path = SETTINGS.config_path.parent / include_path
        if not include_path.is_file():
            raise CollectorManagementError(
                503,
                "collector_not_configured",
                f"A referenced Fluent Bit include is missing: {include_path.name}",
            )


def _validate_with_fluent_bit_if_available(staged_inputs: Path) -> None:
    configured_binary = os.getenv("FLUENT_BIT_PATH", "").strip()
    default_binary = Path(r"C:\Program Files\fluent-bit\bin\fluent-bit.exe")
    binary = Path(configured_binary) if configured_binary else default_binary
    if not binary.is_file():
        return

    main_config = _load_yaml(SETTINGS.config_path)
    includes = main_config.get("includes", [])
    managed_name = SETTINGS.inputs_path.name
    replaced = False
    for index, include in enumerate(includes):
        if Path(str(include)).name == managed_name:
            includes[index] = os.path.relpath(staged_inputs, SETTINGS.config_path.parent)
            replaced = True
    if not replaced:
        raise CollectorManagementError(
            422, "collector_config_invalid", "The main Fluent Bit config does not include its managed-input file."
        )

    candidate_config: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix=".fluent-bit-check-",
            suffix=".yaml", dir=SETTINGS.config_path.parent, delete=False,
        ) as temporary:
            temporary.write(_yaml_text(main_config))
            candidate_config = Path(temporary.name)
        environment = os.environ.copy()
        environment.setdefault("MATEKK_ROOT", str(SETTINGS.repository_root))
        result = subprocess.run(
            [str(binary), "--dry-run", "-c", str(candidate_config)],
            cwd=SETTINGS.repository_root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode:
            detail = (result.stderr or result.stdout or "Fluent Bit rejected the config").strip()
            raise CollectorManagementError(
                422, "collector_config_invalid", detail[-1000:]
            )
    except subprocess.TimeoutExpired as exc:
        raise CollectorManagementError(
            503, "collector_not_configured", "Fluent Bit config validation timed out."
        ) from exc
    except OSError as exc:
        raise CollectorManagementError(
            503, "collector_not_configured", "Could not run Fluent Bit config validation."
        ) from exc
    finally:
        if candidate_config and candidate_config.exists():
            candidate_config.unlink()


def _backup_path(path: Path) -> Path:
    return path.with_name(path.name + ".bak")


def _persist_state(records: list[dict[str, Any]], pending_restart: bool) -> None:
    _configuration_ready()
    if not os.access(SETTINGS.inputs_path, os.W_OK) or not os.access(
        SETTINGS.state_path.parent, os.W_OK
    ):
        raise CollectorManagementError(
            503,
            "collector_not_configured",
            "The managed-input include or state directory is read-only for the API.",
        )
    state = _load_state()
    current_yaml = SETTINGS.inputs_path.read_bytes()
    current_state = (
        SETTINGS.state_path.read_bytes()
        if SETTINGS.state_path.exists()
        else json.dumps(
            {"inputs": state["inputs"], "pending_restart": state["pending_restart"]},
            ensure_ascii=True,
        ).encode("utf-8")
    )
    staged_path: Path | None = None
    try:
        document = {"pipeline": {"inputs": [item["config"] for item in records if item.get("enabled")]}}
        source_filters = [
            {
                "name": "record_modifier",
                "match": item["tag"],
                "record": [f'source_type {item["source_type"]}'],
            }
            for item in records
            if item.get("enabled") and item.get("source_type")
        ]
        if source_filters:
            document["pipeline"]["filters"] = source_filters
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix=f".{SETTINGS.inputs_path.name}.",
            suffix=".candidate", dir=SETTINGS.inputs_path.parent, delete=False,
        ) as temporary:
            temporary.write(_yaml_text(document))
            staged_path = Path(temporary.name)

        _validate_candidate(staged_path, records)
        if not state["pending_restart"]:
            _atomic_write(_backup_path(SETTINGS.inputs_path), current_yaml)
            _atomic_write(_backup_path(SETTINGS.state_path), current_state)
        new_state = json.dumps(
            {"inputs": records, "pending_restart": pending_restart},
            ensure_ascii=True,
            indent=2,
        ).encode("utf-8")
        _atomic_write(SETTINGS.inputs_path, staged_path.read_bytes())
        _atomic_write(SETTINGS.state_path, new_state)
    except CollectorManagementError:
        raise
    except OSError as exc:
        try:
            _atomic_write(SETTINGS.inputs_path, current_yaml)
            _atomic_write(SETTINGS.state_path, current_state)
        except OSError:
            logger.exception("Could not roll back a partial Fluent Bit config write")
        raise CollectorManagementError(
            503, "collector_not_configured", "Could not persist the managed Fluent Bit input configuration."
        ) from exc
    finally:
        if staged_path and staged_path.exists():
            staged_path.unlink()


def _metric_entries(payload: dict[str, Any], section: str) -> dict[str, dict[str, Any]]:
    value = payload.get(section, {})
    return value if isinstance(value, dict) else {}


def _number(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _sum_metric(entries: dict[str, dict[str, Any]], *keys: str) -> int:
    return sum(
        next((_number(entry[key]) for key in keys if entry.get(key) is not None), 0)
        for entry in entries.values()
    )


def _fetch_raw_metrics() -> dict[str, Any]:
    if not SETTINGS.metrics_url:
        raise CollectorManagementError(
            503, "collector_not_configured", "COLLECTOR_METRICS_URL is not configured."
        )
    try:
        response = httpx.get(SETTINGS.metrics_url, timeout=2.5)
        response.raise_for_status()
        raw = response.json()
    except (httpx.RequestError, httpx.HTTPStatusError, ValueError) as exc:
        raise CollectorManagementError(
            503, "collector_unreachable", "Fluent Bit metrics endpoint is unreachable."
        ) from exc
    if not isinstance(raw, dict):
        raise CollectorManagementError(
            503, "collector_unreachable", "Fluent Bit returned an invalid metrics response."
        )
    return raw


def _normalize_metrics(raw: dict[str, Any]) -> dict[str, Any]:
    inputs = _metric_entries(raw, "input")
    outputs = _metric_entries(raw, "output")
    filters = _metric_entries(raw, "filter")
    result = {
        "mode": "live",
        "collectedAt": datetime.now(timezone.utc).isoformat(),
        "inputRecords": _sum_metric(inputs, "records", "proc_records"),
        "outputRecords": _sum_metric(outputs, "proc_records", "records"),
        "inputBytes": _sum_metric(inputs, "bytes", "proc_bytes"),
        "outputBytes": _sum_metric(outputs, "proc_bytes", "bytes"),
        "retries": _sum_metric(outputs, "retries"),
        "droppedRecords": _sum_metric(filters, "drop_records")
        + _sum_metric(outputs, "drop_records"),
        "errors": _sum_metric(inputs, "errors")
        + _sum_metric(outputs, "errors")
        + _sum_metric(outputs, "retries_failed"),
        "uptimeSeconds": _number(raw.get("uptime_sec")) if raw.get("uptime_sec") is not None else None,
    }
    return result


def fetch_metrics() -> dict[str, Any]:
    return _normalize_metrics(_fetch_raw_metrics())


def _per_input_metrics(inputs: list[dict[str, Any]], snapshot: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    metrics = _metric_entries(snapshot or {}, "input")
    indexes: dict[str, int] = {}
    per_input: dict[str, dict[str, Any]] = {}
    now = datetime.now(timezone.utc).isoformat()
    for item in inputs:
        if not item.get("enabled"):
            per_input[item["id"]] = {"status": "disabled", "records": 0, "errors": 0, "lastRecordTime": None}
            continue
        plugin = item.get("name", "")
        index = indexes.get(plugin, 0)
        indexes[plugin] = index + 1
        metric = metrics.get(f"{plugin}.{index}")
        if not metric:
            per_input[item["id"]] = {
                "status": "not_reporting" if snapshot is not None else "unknown",
                "records": 0,
                "errors": 0,
                "lastRecordTime": None,
            }
            continue
        records = _number(metric.get("records", metric.get("proc_records")))
        previous = _input_record_observations.get(item["id"])
        last_record = previous[1] if previous else None
        if previous is None or records > previous[0]:
            last_record = now if records else last_record
        _input_record_observations[item["id"]] = (records, last_record or "")
        per_input[item["id"]] = {
            "status": "running",
            "records": records,
            "errors": _number(metric.get("errors")),
            "lastRecordTime": last_record,
        }
    return per_input


def list_inputs() -> dict[str, Any]:
    state = _load_state()
    inputs = state["inputs"]
    try:
        snapshot = _fetch_raw_metrics()
    except CollectorManagementError:
        snapshot = None
    per_input = _per_input_metrics(inputs, snapshot)
    public_inputs = []
    for item in inputs:
        config = item.get("config", {})
        values = per_input.get(item.get("id"), {})
        public_inputs.append({
            "id": item.get("id"),
            "name": item.get("name"),
            "type": item.get("type"),
            "tag": item.get("tag"),
            "path": item.get("path", config.get("path")),
            "channel": item.get("channel", config.get("channels")),
            "parser": item.get("parser", config.get("parser")),
            "sourceType": item.get("source_type"),
            "enabled": bool(item.get("enabled")),
            "status": values.get("status", "unknown"),
            "lastRecordTime": values.get("lastRecordTime"),
            "records": values.get("records", 0),
            "errors": values.get("errors", 0),
        })
    return {
        "inputs": public_inputs,
        "parsers": _available_parsers(),
        "types": ["tail", "winlog", "winevtlog"] if SETTINGS.profile == "windows" else ["tail", "systemd"],
        "sourceTypes": sorted(SOURCE_TYPES),
        "profile": SETTINGS.profile,
        "pendingRestart": state["pending_restart"],
        "mode": "live",
    }


def toggle_input(input_id: str, enabled: bool) -> dict[str, Any]:
    state = _load_state()
    inputs = copy.deepcopy(state["inputs"])
    selected = next((item for item in inputs if item.get("id") == input_id), None)
    if selected is None:
        raise CollectorManagementError(404, "input_not_found", "Collector input not found.")
    selected["enabled"] = bool(enabled)
    _persist_state(inputs, pending_restart=True)
    return {
        "input": {
            "id": selected["id"],
            "name": selected["name"],
            "type": selected["type"],
            "tag": selected["tag"],
            "path": selected.get("path"),
            "channel": selected.get("channel"),
            "parser": selected.get("parser"),
            "sourceType": selected.get("source_type"),
            "enabled": selected["enabled"],
        },
        "restartRequired": True,
        "pendingRestart": True,
        "mode": "live",
    }


def add_input(body: dict[str, Any]) -> dict[str, Any]:
    state = _load_state()
    inputs = copy.deepcopy(state["inputs"])
    created = _validate_create_input(body, inputs)
    inputs.append(created)
    _persist_state(inputs, pending_restart=True)
    public = {
        "id": created["id"],
        "name": created["name"],
        "type": created["type"],
        "tag": created["tag"],
        "path": created.get("path"),
        "channel": created.get("channel"),
        "parser": created.get("parser"),
        "sourceType": created.get("source_type"),
        "enabled": created["enabled"],
    }
    return {"input": public, "restartRequired": True, "pendingRestart": True, "mode": "live"}


def _restore_pending_config() -> None:
    config_backup = _backup_path(SETTINGS.inputs_path)
    state_backup = _backup_path(SETTINGS.state_path)
    if config_backup.is_file():
        _atomic_write(SETTINGS.inputs_path, config_backup.read_bytes())
    if state_backup.is_file():
        _atomic_write(SETTINGS.state_path, state_backup.read_bytes())


def _mark_applied() -> None:
    state = _load_state()
    state["pending_restart"] = False
    _atomic_write(
        SETTINGS.state_path,
        json.dumps(state, ensure_ascii=True, indent=2).encode("utf-8"),
    )


def _reload_succeeded(response: httpx.Response) -> bool:
    try:
        payload = response.json()
    except ValueError:
        return False
    status = payload.get("status") if isinstance(payload, dict) else None
    reload_state = payload.get("reload") if isinstance(payload, dict) else None
    return (
        reload_state == "done"
        and isinstance(status, int)
        and not isinstance(status, bool)
        and status == 0
    )


def _restore_after_rejected_reload(pending_restart: bool) -> None:
    if not pending_restart:
        return
    _restore_pending_config()
    if not SETTINGS.reload_url:
        return
    try:
        response = httpx.post(SETTINGS.reload_url, json={}, timeout=8)
        response.raise_for_status()
        if not _reload_succeeded(response):
            raise ValueError("Fluent Bit did not confirm the rollback reload.")
    except (httpx.HTTPError, ValueError):
        logger.exception("Fluent Bit rollback reload failed")


@contextmanager
def _restart_file_lock():
    lock_path = SETTINGS.state_path.with_name(SETTINGS.state_path.name + ".restart.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = None
    lock_acquired = False
    try:
        try:
            handle = lock_path.open("r+b")
        except FileNotFoundError:
            handle = lock_path.open("w+b")
        if os.name == "nt":
            import msvcrt

            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise CollectorManagementError(
                    409, "collector_restart_in_progress", "A collector restart is already in progress."
                ) from exc
            lock_acquired = True
        else:
            import fcntl

            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CollectorManagementError(
                    409, "collector_restart_in_progress", "A collector restart is already in progress."
                ) from exc
            lock_acquired = True

        handle.seek(0)
        previous = handle.read().decode("ascii", errors="ignore").strip()
        try:
            previous_restart = float(previous)
        except ValueError:
            previous_restart = 0.0
        now = time.time()
        if now - previous_restart < RESTART_COOLDOWN_SECONDS:
            raise CollectorManagementError(
                429, "collector_restart_rate_limited", "Collector restart is rate limited; try again shortly."
            )
        handle.seek(0)
        handle.truncate()
        handle.write(str(now).encode("ascii"))
        handle.flush()
        os.fsync(handle.fileno())
        yield
    except OSError as exc:
        raise CollectorManagementError(
            503, "collector_not_configured", "Could not acquire the collector restart guard."
        ) from exc
    finally:
        if handle is not None:
            if lock_acquired:
                try:
                    if os.name == "nt":
                        import msvcrt

                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    logger.exception("Could not release the collector restart file lock")
            handle.close()


def restart_collector() -> dict[str, Any]:
    global _last_restart_at
    _configuration_ready()
    if not RESTART_LOCK.acquire(blocking=False):
        raise CollectorManagementError(
            409, "collector_restart_in_progress", "A collector restart is already in progress."
        )
    try:
        with _restart_file_lock():
            now = time.monotonic()
            if (
                _last_restart_at is not None
                and now - _last_restart_at < RESTART_COOLDOWN_SECONDS
            ):
                raise CollectorManagementError(
                    429, "collector_restart_rate_limited", "Collector restart is rate limited; try again shortly."
                )
            _last_restart_at = now
            state = _load_state()
            pending_restart = state["pending_restart"]
            try:
                _validate_candidate(SETTINGS.inputs_path, state["inputs"])
            except CollectorManagementError:
                _restore_after_rejected_reload(pending_restart)
                raise
            if SETTINGS.reload_url:
                try:
                    response = httpx.post(SETTINGS.reload_url, json={}, timeout=8)
                    response.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code >= 500 or exc.response.status_code not in (400, 422):
                        code = (
                            "collector_unreachable"
                            if exc.response.status_code >= 500
                            else "collector_not_configured"
                        )
                        raise CollectorManagementError(
                            503,
                            code,
                            f"Fluent Bit reload endpoint returned HTTP {exc.response.status_code}.",
                        ) from exc
                    _restore_after_rejected_reload(pending_restart)
                    rejection = exc.response.text.strip()
                    detail = (
                        f"Fluent Bit rejected the managed config: {rejection[:800]}"
                        if rejection
                        else "Fluent Bit rejected the managed config; the previous config was restored."
                    )
                    raise CollectorManagementError(
                        422, "collector_config_invalid", detail
                    ) from exc
                except httpx.RequestError as exc:
                    raise CollectorManagementError(
                        503, "collector_unreachable", "Fluent Bit reload endpoint is unreachable."
                    ) from exc
                if not _reload_succeeded(response):
                    _restore_after_rejected_reload(pending_restart)
                    rejection = response.text.strip()
                    detail = (
                        f"Fluent Bit did not confirm a successful reload: {rejection[:800]}"
                        if rejection
                        else "Fluent Bit did not confirm a successful reload; the previous config was restored."
                    )
                    raise CollectorManagementError(
                        422, "collector_config_invalid", detail
                    )
                result = {"status": "reloaded"}
            elif SETTINGS.profile == "windows" and SETTINGS.restart_script.is_file():
                try:
                    result = subprocess.run(
                        [
                            "powershell.exe",
                            "-NoProfile",
                            "-ExecutionPolicy",
                            "Bypass",
                            "-File",
                            str(SETTINGS.restart_script),
                        ],
                        cwd=SETTINGS.repository_root,
                        capture_output=True,
                        text=True,
                        timeout=45,
                        check=False,
                        shell=False,
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    if pending_restart:
                        _restore_pending_config()
                    raise CollectorManagementError(
                        503, "collector_restart_failed", "The fixed Fluent Bit restart script could not complete."
                    ) from exc
                if result.returncode:
                    if pending_restart:
                        _restore_pending_config()
                    raise CollectorManagementError(
                        503, "collector_restart_failed", "Fluent Bit restart failed; the prior managed config was restored."
                    )
                result = {"status": "restarted"}
            else:
                raise CollectorManagementError(
                    503,
                    "collector_not_configured",
                    "No fixed Fluent Bit reload or restart mechanism is configured for this runtime.",
                )
            _mark_applied()
            _input_record_observations.clear()
            return {"status": result["status"], "restartRequired": False, "mode": "live"}
    finally:
        RESTART_LOCK.release()


def collector_health() -> dict[str, Any]:
    global _last_heartbeat
    checked_at = datetime.now(timezone.utc)
    try:
        _configuration_ready()
    except CollectorManagementError as exc:
        return {
            "state": "not_configured",
            "connected": False,
            "lastHeartbeat": _last_heartbeat.isoformat() if _last_heartbeat else None,
            "stale": bool(
                _last_heartbeat
                and (checked_at - _last_heartbeat).total_seconds() > 30
            ),
            "metrics": {},
            "errorCode": exc.code,
            "error": exc.detail,
        }
    try:
        metrics = fetch_metrics()
    except CollectorManagementError as exc:
        return {
            "state": "disconnected",
            "connected": False,
            "lastHeartbeat": _last_heartbeat.isoformat() if _last_heartbeat else None,
            "stale": bool(
                _last_heartbeat
                and (checked_at - _last_heartbeat).total_seconds() > 30
            ),
            "metrics": {},
            "errorCode": exc.code,
            "error": exc.detail,
        }
    _last_heartbeat = datetime.now(timezone.utc)
    return {
        "state": "connected",
        "connected": True,
        "lastHeartbeat": _last_heartbeat.isoformat(),
        "stale": False,
        "metrics": metrics,
        "errorCode": None,
        "error": None,
    }
