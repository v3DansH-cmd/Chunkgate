from typing import List, Optional
from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel
from orchestrator import (
    check_intel,
    complete_independent_task,
    run_queue,
    run_ticket,
    submit,
)
from ticket_store import get_ticket, init_db, intel_put, list_tickets
init_db()
app = FastAPI(title="Zero-Trust Agent Download Gate")
class SubmitReq(BaseModel):
    url: str
    depends_on: Optional[List[str]] = []
    ext: Optional[str] = None
class RunReq(BaseModel):
    stop_at: Optional[int] = 0
class IntelReq(BaseModel):
    sha256: str
    reason: Optional[str] = "MANUAL_FLAG"
    ttl: Optional[int] = 3600
@app.get("/")
def home():
    return FileResponse("index.html")
@app.post("/safe-fetch/submit")
def api_submit(req: SubmitReq):
    return submit(req.url, req.depends_on, req.ext)
@app.post("/safe-fetch/run/{tid}")
async def api_run(tid: str, req: RunReq = RunReq()):
    return await run_ticket(tid, stop_at=req.stop_at or 0)
@app.post("/safe-fetch/resume/{tid}")
async def api_resume(tid: str):
    return await run_ticket(tid, stop_at=0)
@app.post("/safe-fetch/run-queue")
async def api_run_queue():
    return await run_queue()
@app.get("/safe-fetch/status/{tid}")
def api_status(tid: str):
    return get_ticket(tid) or {"error": "NOT_FOUND"}
@app.get("/safe-fetch/tickets")
def api_tickets():
    return list_tickets()
@app.post("/safe-fetch/done/{tid}")
def api_done(tid: str):
    return complete_independent_task(tid)
@app.get("/intel/check/{sha}")
def api_intel_check(sha: str):
    return check_intel(sha)
@app.post("/intel/report")
def api_intel_report(req: IntelReq):
    intel_put(req.sha256, "MALICIOUS", req.reason, req.ttl)
    return {"status": "STORED", "sha256": req.sha256}