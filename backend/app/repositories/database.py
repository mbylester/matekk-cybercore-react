"""SQLite storage for alerts and agents."""
import sqlite3
import threading
import time
from typing import Optional

from ..core.config import DB_PATH

lock = threading.Lock()
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row

db.execute("""CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY, ts REAL, agent_id TEXT, hostname TEXT,
    rule_id INTEGER, level INTEGER, description TEXT, source_ip TEXT, log TEXT)""")
db.execute("""CREATE TABLE IF NOT EXISTS agents(
    agent_id TEXT PRIMARY KEY, hostname TEXT, last_seen REAL)""")


def touch_agent(agent_id: str, hostname: str):
    with lock:
        db.execute(
            "INSERT INTO agents VALUES(?,?,?) ON CONFLICT(agent_id) DO UPDATE "
            "SET hostname=excluded.hostname, last_seen=excluded.last_seen",
            (agent_id, hostname, time.time()))
        db.commit()


def save_alert(agent_id, hostname, ts, rule_id, level, desc, ip, log):
    with lock:
        db.execute(
            "INSERT INTO alerts(ts,agent_id,hostname,rule_id,level,description,source_ip,log)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (ts, agent_id, hostname, rule_id, level, desc, ip, log[:1000]))
        db.commit()
    print(f"[ALERT L{level}] rule {rule_id} {hostname}: {desc} | {log[:120]}")


def get_alerts(min_level: int = 0, agent_id: Optional[str] = None, limit: int = 100):
    q, args = "SELECT * FROM alerts WHERE level>=?", [min_level]
    if agent_id:
        q += " AND agent_id=?"
        args.append(agent_id)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(min(limit, 1000))
    with lock:
        return [dict(r) for r in db.execute(q, args)]


def get_agents():
    with lock:
        rows = [dict(r) for r in db.execute("SELECT * FROM agents")]
    for r in rows:
        r["status"] = "active" if time.time() - r["last_seen"] < 60 else "disconnected"
    return rows