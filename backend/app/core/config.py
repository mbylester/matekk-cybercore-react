import os
import re
from pathlib import Path

from dotenv import load_dotenv


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(str(raw).strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < 1 and name == "EVENT_RETENTION_DAYS":
        raise ValueError("EVENT_RETENTION_DAYS must be at least 1")
    return value


def _positive_int(name: str, default: int) -> int:
    value = _env_int(name, default)
    if value < 1:
        raise ValueError(f"{name} must be at least 1")
    return value


backend_dir = Path(__file__).resolve().parents[2]
BACKEND_ROOT = backend_dir
load_dotenv(backend_dir / ".env")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}

API_KEY = os.getenv("SIEM_KEY") or os.getenv("API_KEY", "")
EVENT_READ_KEY = os.getenv("EVENT_READ_KEY", "")
DATABASE_URL = os.getenv("DATABASE_URL")
USING_DEFAULT_DATABASE = not DATABASE_URL
if USING_DEFAULT_DATABASE:
    DATABASE_URL = f"sqlite:///{(backend_dir / 'cybercore.sqlite').as_posix()}"
DETECTION_ENVIRONMENTS = frozenset({"dev", "test", "prod"})
DETECTION_ENVIRONMENT = os.getenv("DETECTION_ENVIRONMENT", "dev").strip().casefold()
if DETECTION_ENVIRONMENT not in DETECTION_ENVIRONMENTS:
    raise ValueError(
        "DETECTION_ENVIRONMENT must be one of: dev, test, prod"
    )
APP_ENV = os.getenv(
    "APP_ENV",
    os.getenv("ENVIRONMENT", DETECTION_ENVIRONMENT),
).strip().casefold()
if APP_ENV not in DETECTION_ENVIRONMENTS:
    raise ValueError("APP_ENV must be one of: dev, test, prod")
SCHEDULER_ENABLED = _env_bool("SCHEDULER_ENABLED", False)
ALLOW_LEGACY_AGENT_KEY = _env_bool("ALLOW_LEGACY_AGENT_KEY", APP_ENV != "prod")
API_BIND_ADDRESS = os.getenv("API_BIND_ADDRESS", "127.0.0.1").strip()
OIDC_ISSUER_URL = os.getenv("OIDC_ISSUER_URL", "").rstrip("/")
OIDC_AUDIENCE = os.getenv("OIDC_AUDIENCE", "")
OIDC_JWKS_URL = os.getenv("OIDC_JWKS_URL", "").strip().rstrip("/")
KEYCLOAK_DIRECTORY_CLIENT_ID = os.getenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "").strip()
KEYCLOAK_DIRECTORY_CLIENT_SECRET = os.getenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "").strip()
KEYCLOAK_DIRECTORY_WRITE_CLIENT_ID = os.getenv(
    "KEYCLOAK_DIRECTORY_WRITE_CLIENT_ID", ""
).strip()
KEYCLOAK_DIRECTORY_WRITE_CLIENT_SECRET = os.getenv(
    "KEYCLOAK_DIRECTORY_WRITE_CLIENT_SECRET", ""
).strip()
KEYCLOAK_DIRECTORY_ADMIN_BASE_URL = os.getenv(
    "KEYCLOAK_DIRECTORY_ADMIN_BASE_URL", ""
).strip().rstrip("/")
KEYCLOAK_DIRECTORY_REALM = os.getenv("KEYCLOAK_DIRECTORY_REALM", "").strip()
KEYCLOAK_DIRECTORY_ROLE_NAMES = tuple(
    role.strip()
    for role in os.getenv(
        "KEYCLOAK_DIRECTORY_ROLE_NAMES", "viewer,analyst,admin"
    ).split(",")
    if role.strip()
)
KEYCLOAK_DIRECTORY_WRITES_ENABLED = _env_bool(
    "KEYCLOAK_DIRECTORY_WRITES_ENABLED", False
)
KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX = os.getenv(
    "KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX", ""
).strip().rstrip("/")
CORS_ALLOW_ORIGINS = tuple(
    origin.strip()
    for origin in os.getenv("CORS_ALLOW_ORIGINS", "").split(",")
    if origin.strip()
)
DEMO_AUTH = _env_bool("DEMO_AUTH", False)
if DEMO_AUTH and DETECTION_ENVIRONMENT == "prod":
    raise ValueError("DEMO_AUTH cannot be enabled when DETECTION_ENVIRONMENT=prod")
if DEMO_AUTH and API_BIND_ADDRESS not in {"127.0.0.1", "localhost", "::1"}:
    raise ValueError("DEMO_AUTH is only allowed on a loopback API bind address")
DEMO_AUTH_USERNAME = os.getenv("DEMO_AUTH_USERNAME", "demo-user").strip() or "demo-user"
DEMO_AUTH_ROLES = tuple(
    role.strip().lower()
    for role in os.getenv("DEMO_AUTH_ROLES", "").split(",")
    if role.strip()
)
DEMO_AUTH_GROUPS = tuple(
    group.strip()
    for group in os.getenv("DEMO_AUTH_GROUPS", "").split(",")
    if group.strip()
)
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ALERT_CREATED_WORKFLOWS_ENABLED = os.getenv(
    "ALERT_CREATED_WORKFLOWS_ENABLED", "false"
).strip().lower() in {"1", "true", "yes", "on"}
SHUFFLE_WEBHOOK_URL = os.getenv("SHUFFLE_WEBHOOK_URL", "")
SHUFFLE_WEBHOOK_TOKEN = os.getenv("SHUFFLE_WEBHOOK_TOKEN", "")
SHUFFLE_API_URL = os.getenv("SHUFFLE_API_URL", "")
SHUFFLE_API_KEY = os.getenv("SHUFFLE_API_KEY", "")
SHUFFLE_ORG_ID = os.getenv("SHUFFLE_ORG_ID", "")
SOAR_PUBLIC_API_BASE_URL = os.getenv("SOAR_PUBLIC_API_BASE_URL", "").rstrip("/")
SOAR_ENCRYPTION_KEY = os.getenv("SOAR_ENCRYPTION_KEY", "")
SOAR_CALLBACK_SECRET = os.getenv("SOAR_CALLBACK_SECRET", "")
DB_PATH = os.getenv("DB_PATH", str(BACKEND_ROOT / "cybercore.sqlite"))
EVENT_RETENTION_DAYS = _env_int("EVENT_RETENTION_DAYS", 30)
# Non-alert/benign ingested logs are purged quickly to limit storage growth.
# Attack-related logs (same host/agent near a detection alert) are kept for
# EVENT_RETENTION_DAYS.
NON_ALERT_EVENT_RETENTION_MINUTES = _positive_int("NON_ALERT_EVENT_RETENTION_MINUTES", 10)
HOST_GRAPH_CACHE_TTL_SECONDS = min(
    _positive_int("HOST_GRAPH_CACHE_TTL_SECONDS", 30),
    300,
)
MITRE_COVERAGE_CACHE_TTL_SECONDS = min(
    _positive_int("MITRE_COVERAGE_CACHE_TTL_SECONDS", 15),
    300,
)
HOST_PORT_SCAN_THRESHOLD = min(
    _positive_int("HOST_PORT_SCAN_THRESHOLD", 20),
    10_000,
)
_entity_raw_redaction_extra_keys = tuple(
    value.strip().lower()
    for value in os.getenv("ENTITY_RAW_REDACTION_EXTRA_KEYS", "").split(",")
    if value.strip()
)
if len(_entity_raw_redaction_extra_keys) > 32 or any(
    not re.fullmatch(r"[a-z0-9_-]{1,64}", key)
    for key in _entity_raw_redaction_extra_keys
):
    raise ValueError(
        "ENTITY_RAW_REDACTION_EXTRA_KEYS must contain at most 32 comma-separated "
        "keys using letters, numbers, underscores, or hyphens"
    )
ENTITY_RAW_REDACTION_EXTRA_KEYS = _entity_raw_redaction_extra_keys
CASE_SLA_TARGET_HOURS = {
    "critical": _positive_int("CASE_SLA_CRITICAL_HOURS", 1),
    "high": _positive_int("CASE_SLA_HIGH_HOURS", 4),
    "medium": _positive_int("CASE_SLA_MEDIUM_HOURS", 24),
    "low": _positive_int("CASE_SLA_LOW_HOURS", 72),
}
CASE_SLA_DUE_SOON_HOURS = _positive_int("CASE_SLA_DUE_SOON_HOURS", 1)
TASK_SLA_DUE_SOON_HOURS = _positive_int("TASK_SLA_DUE_SOON_HOURS", 24)
SLA_ESCALATION_SCAN_SECONDS = _positive_int("SLA_ESCALATION_SCAN_SECONDS", 60)
_simulation_setting = os.getenv(
    "SIMULATED_ATTACKS_ENABLED", "true" if USING_DEFAULT_DATABASE else "false"
).strip().lower()
if _simulation_setting not in {"1", "true", "yes", "on", "0", "false", "no", "off"}:
    raise ValueError("SIMULATED_ATTACKS_ENABLED must be a boolean value")
SIMULATED_ATTACKS_ENABLED = _simulation_setting in {"1", "true", "yes", "on"}
if SIMULATED_ATTACKS_ENABLED and not DATABASE_URL.startswith("sqlite:"):
    raise ValueError("Synthetic attack simulation is restricted to SQLite databases")
OCSF_DEVICE_TYPE_ID = _env_int("OCSF_DEVICE_TYPE_ID", 2)

if OCSF_DEVICE_TYPE_ID not in range(1, 16):
    raise ValueError("OCSF_DEVICE_TYPE_ID must be a valid OCSF endpoint type ID (1-15)")

REPORT_OUTPUT_DIR = os.getenv("REPORT_OUTPUT_DIR", "")
REPORT_RETENTION_DAYS = _env_int("REPORT_RETENTION_DAYS", 30)
REPORT_MAX_ROWS = _env_int("REPORT_MAX_ROWS", 10_000)
REPORT_MAX_BYTES = _env_int("REPORT_MAX_BYTES", 25 * 1024 * 1024)
REPORT_MAX_CONCURRENT_USER = _env_int("REPORT_MAX_CONCURRENT_USER", 3)
REPORT_MAX_CONCURRENT_GLOBAL = _env_int("REPORT_MAX_CONCURRENT_GLOBAL", 10)
REPORT_SCHEDULE_MAX_PER_USER = _env_int("REPORT_SCHEDULE_MAX_PER_USER", 10)
AUDIT_ANALYST_FULL_READ = os.getenv("AUDIT_ANALYST_FULL_READ", "false").strip().lower() in {
    "1", "true", "yes", "on"
}

EVIDENCE_S3_ENDPOINT_URL = os.getenv("EVIDENCE_S3_ENDPOINT_URL", "http://localhost:8333")
EVIDENCE_S3_REGION = os.getenv("EVIDENCE_S3_REGION", "us-east-1")
EVIDENCE_S3_BUCKET = os.getenv("EVIDENCE_S3_BUCKET", "matekk-evidence")
EVIDENCE_S3_ACCESS_KEY = os.getenv("EVIDENCE_S3_ACCESS_KEY", "")
EVIDENCE_S3_SECRET_KEY = os.getenv("EVIDENCE_S3_SECRET_KEY", "")
EVIDENCE_SIGNED_URL_TTL = _env_int("EVIDENCE_SIGNED_URL_TTL", 180)
if not 60 <= EVIDENCE_SIGNED_URL_TTL <= 300:
    raise ValueError("EVIDENCE_SIGNED_URL_TTL must be between 60 and 300 seconds")
EVIDENCE_MAX_FILE_SIZE = _env_int("EVIDENCE_MAX_FILE_SIZE", 50 * 1024 * 1024)
if EVIDENCE_MAX_FILE_SIZE < 1:
    raise ValueError("EVIDENCE_MAX_FILE_SIZE must be at least 1 byte")
EVIDENCE_RETENTION_DAYS = _env_int("EVIDENCE_RETENTION_DAYS", 365)
if EVIDENCE_RETENTION_DAYS < 1:
    raise ValueError("EVIDENCE_RETENTION_DAYS must be at least 1")
EVIDENCE_DELETE_GRACE_DAYS = _env_int("EVIDENCE_DELETE_GRACE_DAYS", 30)
if EVIDENCE_DELETE_GRACE_DAYS < 1:
    raise ValueError("EVIDENCE_DELETE_GRACE_DAYS must be at least 1")
EVIDENCE_ALLOWED_EXTENSIONS = frozenset(
    extension.strip().lower().lstrip(".")
    for extension in os.getenv(
        "EVIDENCE_ALLOWED_EXTENSIONS", "pdf,png,jpg,jpeg,txt,log,csv,json,zip"
    ).split(",")
    if extension.strip()
)
METRICS_TOKEN = os.getenv("METRICS_TOKEN", "")
OTEL_ENABLED = os.getenv("OTEL_ENABLED", "false").strip().lower() in {
    "1", "true", "yes", "on"
}
OTEL_SERVICE_NAME = os.getenv("OTEL_SERVICE_NAME", "matekk-cybercore-api")
OTEL_EXPORTER_OTLP_ENDPOINT = os.getenv(
    "OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317"
)
SENTRY_DSN = os.getenv("SENTRY_DSN", "")
