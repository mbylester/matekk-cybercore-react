import os

API_KEY = os.getenv("SIEM_KEY")
DB_PATH = os.getenv("DB_PATH", "alert.db")