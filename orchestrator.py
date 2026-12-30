import json
import os
import time
import uuid
from urllib.parse import urlparse
from chunk_scanner import fetch_and_scan
from ticket_store import (
    ST_BLOCKED,
    ST_DONE,
    ST_PARTIAL,
    ST_PENDING,
    ST_VERIFIED,
    get_ticket,
    intel_get,
    list_tickets,
    recompute_fan_in,
    update_ticket,
    upsert_ticket,
)
def submit(url: str, depends_on=None, ext: str = None):
    tid = str(uuid.uuid4())[:8]
    if not ext:
        ext = os.path.splitext(urlparse(url).path)[1].lower() or ".bin"
    upsert_ticket(
        {
            "id": tid,
            "url": url,
            "ext": ext,
            "state": ST_PENDING,
            "depends_on": json.dumps(depends_on or []),
            "fan_in": 0,
            "bytes_verified": 0,
            "total_bytes": 0,
            "etag": "",
            "last_modified": "",
            "overlap_hex": "",
            "sha256": "",
            "path": "",
            "reason": "",
            "receipt": "",
            "updated_at": time.time(),
        }
    )
    recompute_fan_in()
    return get_ticket(tid)
def check_intel(sha: str):
    return intel_get(sha) or {"sha256": sha, "verdict": "UNKNOWN"}
async def run_ticket(tid: str, stop_at: int = 0):
    ticket = get_ticket(tid)
    if not ticket:
        return {"error": "NOT_FOUND"}
    if ticket["state"] in (ST_VERIFIED, ST_BLOCKED, ST_DONE):
        return ticket
    return await fetch_and_scan(ticket, stop_at=stop_at)
async def run_queue():
    pending = [
        t for t in list_tickets() if t["state"] in (ST_PENDING, ST_PARTIAL)
    ]
    pending.sort(key=lambda x: (-x["fan_in"], x["updated_at"]))
    results = []
    for t in pending:
        results.append(await run_ticket(t["id"]))
    return results
def complete_independent_task(tid: str):
    ticket = get_ticket(tid)
    if not ticket:
        return {"error": "NOT_FOUND"}
    update_ticket(tid, state=ST_DONE)
    return get_ticket(tid)