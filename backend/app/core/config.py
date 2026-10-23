import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[2] / ".env")

API_KEY = os.getenv("SIEM_KEY")
EVENT_READ_KEY = os.getenv("EVENT_READ_KEY", "")
DATABASE_URL = os.getenv("DATABASE_URL")
DB_PATH = os.getenv("DB_PATH", "alert.db")
EVENT_RETENTION_DAYS = int(os.getenv("EVENT_RETENTION_DAYS", "30"))
if EVENT_RETENTION_DAYS < 1:
    raise ValueError("EVENT_RETENTION_DAYS must be at least 1")
OCSF_DEVICE_TYPE_ID = int(os.getenv("OCSF_DEVICE_TYPE_ID", "2"))
if OCSF_DEVICE_TYPE_ID not in range(1, 16):
    raise ValueError("OCSF_DEVICE_TYPE_ID must be a valid OCSF endpoint type ID (1-15)")
