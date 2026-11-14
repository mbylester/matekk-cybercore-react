import os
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


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


BACKEND_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND_ROOT / ".env")

API_KEY = os.getenv("SIEM_KEY") or os.getenv("API_KEY")
EVENT_READ_KEY = os.getenv("EVENT_READ_KEY", "")
DATABASE_URL = os.getenv("DATABASE_URL") or "sqlite:///backend/data/cybercore.db"
DETECTION_ENVIRONMENTS = frozenset({"dev", "test", "prod"})
DETECTION_ENVIRONMENT = os.getenv("DETECTION_ENVIRONMENT", "dev").strip().casefold()
if DETECTION_ENVIRONMENT not in DETECTION_ENVIRONMENTS:
    raise ValueError(
        "DETECTION_ENVIRONMENT must be one of: dev, test, prod"
    )
OIDC_ISSUER_URL = os.getenv("OIDC_ISSUER_URL", "").rstrip("/")
OIDC_AUDIENCE = os.getenv("OIDC_AUDIENCE", "")
OIDC_JWKS_URL = os.getenv("OIDC_JWKS_URL", "").strip().rstrip("/")
DEMO_AUTH = _env_bool("DEMO_AUTH", not (OIDC_ISSUER_URL and OIDC_AUDIENCE))
DEMO_AUTH_USERNAME = os.getenv("DEMO_AUTH_USERNAME", "demo-user").strip() or "demo-user"
DEMO_AUTH_ROLES = tuple(
    role.strip().lower()
    for role in os.getenv("DEMO_AUTH_ROLES", "").split(",")
    if role.strip()
)
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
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
DB_PATH = os.getenv("DB_PATH", "alert.db")
EVENT_RETENTION_DAYS = _env_int("EVENT_RETENTION_DAYS", 30)
if EVENT_RETENTION_DAYS < 1:
    raise ValueError("EVENT_RETENTION_DAYS must be at least 1")
OCSF_DEVICE_TYPE_ID = _env_int("OCSF_DEVICE_TYPE_ID", 2)
if OCSF_DEVICE_TYPE_ID not in range(1, 16):
    raise ValueError("OCSF_DEVICE_TYPE_ID must be a valid OCSF endpoint type ID (1-15)")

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
