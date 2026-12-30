# Zero-Trust Agent Download Gate (MVP)

A non-blocking, fail-fast HTTP `Range` security gate for AI agents that verifies external files in the background, resumes across dropped connections, marks verified content as `tainted: true`, and shares short-lived malicious SHA-256 verdicts across agents.

## Run Locally

### Terminal 1 — Mock target server (supports `Range`, `If-Range`, strong `ETag`)
```bash
python3 demo_server.py
```

### Terminal 2 — Gate API & Dashboard
```bash
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

## Demo Scenarios
1. **Fake executable (`fake_exe.jpg`)** -> click **Run** -> blocked at Chunk 0 (`EXECUTABLE_MAGIC`).
2. **Weak-network drop & resume (`clean.jpg`)** -> click **Drop@32KB** -> pauses at `PARTIAL_DOWNLOAD` -> click **Resume** -> completes to `VERIFIED` with `tainted=true`.
3. **Polyglot JPEG (`polyglot.jpg`)** -> click **Run** -> blocked at EOF (`JPEG_TRAILING_PAYLOAD`) and auto-stored in the shared TTL intel cache. Click **Copy Hash** -> **Check Shared Intel**.
4. **Prompt injection hint (`prompt_inj.txt`)** -> click **Run** -> completes with `PROMPT_INJECTION_HINT` warning and `tainted=true`.
