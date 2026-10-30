import os
import re
from pathlib import Path

from dotenv import load_dotenv


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    match = re.search(r"[-+]?\d+", str(raw).strip())
    if match is None:
        raise ValueError(f"{name} must be an integer, got {raw!r}")
    value = int(match.group(0))
    if value < 1 and name == "EVENT_RETENTION_DAYS":
        raise ValueError("EVENT_RETENTION_DAYS must be at least 1")
    return value


load_dotenv(Path(__file__).resolve().parents[2] / ".env")

API_KEY = os.getenv("SIEM_KEY") or os.getenv("API_KEY")
EVENT_READ_KEY = os.getenv("EVENT_READ_KEY", "")
DATABASE_URL = os.getenv("DATABASE_URL")
OIDC_ISSUER_URL = os.getenv("OIDC_ISSUER_URL", "").rstrip("/")
OIDC_AUDIENCE = os.getenv("OIDC_AUDIENCE", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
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
