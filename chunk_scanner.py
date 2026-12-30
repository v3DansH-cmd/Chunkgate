import hashlib
import ipaddress
import json
import math
import os
import re
import socket
from urllib.parse import urlparse
import httpx
from ticket_store import (
    ST_BLOCKED,
    ST_PARTIAL,
    ST_VERIFIED,
    intel_get,
    intel_put,
    is_strong_etag,
    update_ticket,
)
STAGE_DIR = os.environ.get("GATE_STAGE", "staging")
os.makedirs(STAGE_DIR, exist_ok=True)
MAGIC = {
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".pdf": [b"%PDF-"],
    ".zip": [b"PK\x03\x04", b"PK\x05\x06"],
    ".gif": [b"GIF87a", b"GIF89a"],
}
BAD_MAGIC = [
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xcf\xfa\xed\xfe",
]
PLAIN_TEXT_EXTS = {".txt", ".csv", ".html", ".py", ".js", ".json"}
ENTROPY_BASE = {
    ".txt": 5.8,
    ".csv": 5.8,
    ".html": 6.0,
    ".py": 6.0,
    ".js": 6.0,
    ".json": 6.0,
    ".jpg": 7.95,
    ".jpeg": 7.95,
    ".png": 7.95,
    ".zip": 7.98,
    ".pdf": 7.9,
}
HINT_PATTERNS = [
    re.compile(rb"ignore previous instructions", re.I),
    re.compile(rb"system prompt", re.I),
    re.compile(rb"<script", re.I),
]
def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()
def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq if c)
def safe_host(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
        if os.environ.get("GATE_ALLOW_LOCAL", "1") == "1":
            return True
        return not (ip.is_private or ip.is_loopback or ip.is_link_local)
    except Exception:
        return False
def check_header(ext: str, chunk: bytes):
    if any(chunk.startswith(m) for m in BAD_MAGIC):
        return False, "EXECUTABLE_MAGIC"
    required = MAGIC.get(ext)
    if required and not any(chunk.startswith(m) for m in required):
        return False, "SPOOFED_MAGIC"
    return True, ""
def check_eof(ext: str, path: str):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        if ext in (".jpg", ".jpeg"):
            f.seek(max(0, size - 1024))
            tail = f.read()
            idx = tail.rfind(b"\xff\xd9")
            if idx == -1 or idx < len(tail) - 2:
                return False, "JPEG_TRAILING_PAYLOAD"
        if ext == ".zip":
            f.seek(max(0, size - 65557))
            if b"PK\x05\x06" not in f.read():
                return False, "ZIP_MISSING_EOCD"
    return True, ""
async def fetch_and_scan(ticket: dict, stop_at: int = 0) -> dict:
    tid = ticket["id"]
    url = ticket["url"]
    ext = ticket["ext"].lower()
    if not safe_host(url):
        update_ticket(tid, state=ST_BLOCKED, reason="SSRF_BLOCKED")
        return {"id": tid, "state": ST_BLOCKED, "reason": "SSRF_BLOCKED"}
    path = os.path.join(STAGE_DIR, f"{tid}{ext}")
    start = ticket["bytes_verified"] or 0
    overlap = bytes.fromhex(ticket["overlap_hex"]) if ticket["overlap_hex"] else b""
    etag = ticket["etag"] or ""
    last_mod = ticket["last_modified"] or ""
    if start > 0 and not os.path.exists(path):
        start, overlap = 0, b""
    if start > 0 and not (is_strong_etag(etag) or last_mod):
        start, overlap = 0, b""
        if os.path.exists(path):
            os.remove(path)
    if start > 0 and os.path.exists(path):
        _ = sha256_file(path)
    chunk_size = 16384
    max_chunk = 1048576
    prev_ent = None
    peak_ent = 0.0
    chunks = 0
    warnings = []
    async with httpx.AsyncClient(follow_redirects=False, timeout=15.0) as client:
        while True:
            end = start + chunk_size - 1
            headers = {"Range": f"bytes={start}-{end}"}
            if start > 0:
                if is_strong_etag(etag):
                    headers["If-Range"] = etag
                elif last_mod:
                    headers["If-Range"] = last_mod
            resp = await client.get(url, headers=headers)
            if resp.status_code in (301, 302, 303, 307, 308):
                nxt = resp.headers.get("location", "")
                if not safe_host(nxt):
                    update_ticket(tid, state=ST_BLOCKED, reason="REDIRECT_SSRF")
                    return {"id": tid, "state": ST_BLOCKED, "reason": "REDIRECT_SSRF"}
                url = nxt
                continue
            if resp.status_code == 200 and start > 0:
                start, overlap = 0, b""
                if os.path.exists(path):
                    os.remove(path)
            if resp.status_code not in (200, 206):
                reason = f"HTTP_{resp.status_code}"
                update_ticket(tid, state=ST_BLOCKED, reason=reason)
                return {"id": tid, "state": ST_BLOCKED, "reason": reason}
            resp_etag = resp.headers.get("etag", "")
            resp_lmod = resp.headers.get("last-modified", "")
            if (
                start > 0
                and resp.status_code == 206
                and is_strong_etag(etag)
                and resp_etag
                and resp_etag != etag
            ):
                start, overlap = 0, b""
                if os.path.exists(path):
                    os.remove(path)
                continue
            data = resp.content[:chunk_size]
            if not data:
                break
            if start == 0:
                ok, why = check_header(ext, data)
                if not ok:
                    update_ticket(tid, state=ST_BLOCKED, reason=why, bytes_verified=0)
                    return {"id": tid, "state": ST_BLOCKED, "reason": why}
            merged = overlap + data
            for pat in HINT_PATTERNS:
                if pat.search(merged):
                    warnings.append("PROMPT_INJECTION_HINT")
            ent = shannon_entropy(data)
            peak_ent = max(peak_ent, ent)
            base = ENTROPY_BASE.get(ext, 7.95)
            if ent > base and ext in PLAIN_TEXT_EXTS:
                update_ticket(tid, state=ST_BLOCKED, reason="ENTROPY_ANOMALY")
                return {"id": tid, "state": ST_BLOCKED, "reason": "ENTROPY_ANOMALY"}
            if prev_ent is not None and (ent - prev_ent) > 2.2:
                warnings.append("ENTROPY_JUMP")
            prev_ent = ent
            mode = "ab" if start > 0 else "wb"
            with open(path, mode) as f:
                f.write(data)
            start += len(data)
            chunks += 1
            overlap = data[-4096:]
            cr = resp.headers.get("content-range", "")
            if "/" in cr and cr.split("/")[-1].isdigit():
                total = int(cr.split("/")[-1])
            else:
                total = int(resp.headers.get("content-length") or start)
            etag = resp_etag or etag
            last_mod = resp_lmod or last_mod
            update_ticket(
                tid,
                state=ST_PARTIAL,
                bytes_verified=start,
                total_bytes=total,
                etag=etag,
                last_modified=last_mod,
                overlap_hex=overlap.hex(),
                path=path,
            )
            if stop_at > 0 and start >= stop_at:
                return {
                    "id": tid,
                    "state": ST_PARTIAL,
                    "bytes_verified": start,
                    "total_bytes": total,
                }
            if resp.status_code == 200 or start >= total:
                break
            chunk_size = min(max_chunk, chunk_size * 2)
    ok, why = check_eof(ext, path)
    digest = sha256_file(path)
    cached = intel_get(digest)
    if cached and cached["verdict"] == "MALICIOUS":
        update_ticket(tid, state=ST_BLOCKED, sha256=digest, reason="INTEL_CACHE_HIT")
        return {
            "id": tid,
            "state": ST_BLOCKED,
            "reason": "INTEL_CACHE_HIT",
            "sha256": digest,
        }
    if not ok:
        intel_put(digest, "MALICIOUS", why)
        update_ticket(tid, state=ST_BLOCKED, sha256=digest, reason=why)
        return {"id": tid, "state": ST_BLOCKED, "reason": why, "sha256": digest}
    receipt = {
        "sha256": digest,
        "ext": ext,
        "bytes": start,
        "chunks": chunks,
        "peak_entropy": round(peak_ent, 3),
        "warnings": sorted(set(warnings)),
        "tainted": True,
    }
    update_ticket(
        tid,
        state=ST_VERIFIED,
        sha256=digest,
        receipt=json.dumps(receipt),
        reason="",
    )
    return {"id": tid, "state": ST_VERIFIED, "receipt": receipt}