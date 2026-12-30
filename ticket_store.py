import json
import os
import sqlite3
import time
DB_PATH = os.environ.get("GATE_DB", "gate.db")
ST_PENDING = "PENDING"
ST_PARTIAL = "PARTIAL_DOWNLOAD"
ST_VERIFIED = "VERIFIED"
ST_BLOCKED = "BLOCKED"
ST_DONE = "TASK_DONE"
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS tickets (
            id TEXT PRIMARY KEY,
            url TEXT,
            ext TEXT,
            state TEXT,
            depends_on TEXT,
            fan_in INTEGER DEFAULT 0,
            bytes_verified INTEGER DEFAULT 0,
            total_bytes INTEGER DEFAULT 0,
            etag TEXT,
            last_modified TEXT,
            overlap_hex TEXT,
            sha256 TEXT,
            path TEXT,
            reason TEXT,
            receipt TEXT,
            updated_at REAL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS intel (
            sha256 TEXT PRIMARY KEY,
            verdict TEXT,
            reason TEXT,
            expires_at REAL
        )"""
    )
    conn.commit()
    conn.close()
def is_strong_etag(etag: str) -> bool:
    return bool(etag) and not etag.startswith("W/")
def upsert_ticket(data: dict):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """INSERT OR REPLACE INTO tickets VALUES (
            :id, :url, :ext, :state, :depends_on, :fan_in,
            :bytes_verified, :total_bytes, :etag, :last_modified,
            :overlap_hex, :sha256, :path, :reason, :receipt, :updated_at
        )""",
        data,
    )
    conn.commit()
    conn.close()
def update_ticket(tid: str, **kwargs):
    kwargs["updated_at"] = time.time()
    cols = ", ".join(f"{k}=?" for k in kwargs)
    vals = list(kwargs.values()) + [tid]
    conn = sqlite3.connect(DB_PATH)
    conn.execute(f"UPDATE tickets SET {cols} WHERE id=?", vals)
    conn.commit()
    conn.close()
def get_ticket(tid: str):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM tickets WHERE id=?", (tid,)).fetchone()
    conn.close()
    return dict(row) if row else None
def list_tickets():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM tickets ORDER BY fan_in DESC, updated_at ASC"
        ).fetchall()
    ]
    conn.close()
    return rows
def recompute_fan_in():
    rows = list_tickets()
    counts = {r["id"]: 0 for r in rows}
    for r in rows:
        for dep in json.loads(r["depends_on"] or "[]"):
            if dep in counts:
                counts[dep] += 1
    conn = sqlite3.connect(DB_PATH)
    for tid, cnt in counts.items():
        conn.execute("UPDATE tickets SET fan_in=? WHERE id=?", (cnt, tid))
    conn.commit()
    conn.close()
def intel_put(sha: str, verdict: str, reason: str, ttl: int = 3600):
    if verdict != "MALICIOUS":
        return
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT OR REPLACE INTO intel VALUES (?, ?, ?, ?)",
        (sha, verdict, reason, time.time() + ttl),
    )
    conn.commit()
    conn.close()
def intel_get(sha: str):
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT verdict, reason, expires_at FROM intel WHERE sha256=?",
        (sha,),
    ).fetchone()
    conn.close()
    if not row or row[2] < time.time():
        return None
    return {
        "sha256": sha,
        "verdict": row[0],
        "reason": row[1],
        "expires_at": row[2],
    }