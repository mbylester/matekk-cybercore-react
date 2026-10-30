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


backend_dir = Path(__file__).resolve().parents[2]
load_dotenv(backend_dir / ".env")

API_KEY = os.getenv("SIEM_KEY") or os.getenv("API_KEY", "")
EVENT_READ_KEY = os.getenv("EVENT_READ_KEY", "")
DATABASE_URL = os.getenv("DATABASE_URL")
USING_DEFAULT_DATABASE = not DATABASE_URL
if USING_DEFAULT_DATABASE:
    DATABASE_URL = f"sqlite:///{(backend_dir / 'cybercore.sqlite').as_posix()}"

DB_PATH = os.getenv("DB_PATH", str(backend_dir / "cybercore.sqlite"))
EVENT_RETENTION_DAYS = _env_int("EVENT_RETENTION_DAYS", 30)
_simulation_setting = os.getenv(
    "SIMULATED_ATTACKS_ENABLED", "true" if USING_DEFAULT_DATABASE else "false"
).strip().lower()
if _simulation_setting not in {"1", "true", "yes", "on", "0", "false", "no", "off"}:
    raise ValueError("SIMULATED_ATTACKS_ENABLED must be a boolean value")
SIMULATED_ATTACKS_ENABLED = _simulation_setting in {"1", "true", "yes", "on"}
if SIMULATED_ATTACKS_ENABLED and not USING_DEFAULT_DATABASE:
    raise ValueError("Synthetic attack simulation is restricted to the default local database")
OCSF_DEVICE_TYPE_ID = _env_int("OCSF_DEVICE_TYPE_ID", 2)

if OCSF_DEVICE_TYPE_ID not in range(1, 16):
    raise ValueError("OCSF_DEVICE_TYPE_ID must be a valid OCSF endpoint type ID (1-15)")
