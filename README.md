# Chunkgate

A non-blocking, fail-fast HTTP `Range` security gate for AI agents that verifies external files in the background, resumes across dropped connections, marks verified content as `tainted: true`, and shares short-lived malicious SHA-256 verdicts across agents.

## Run Locally

## Link:
https://chunkgate.onrender.com/

## Demo Scenarios
1. **Fake executable (`fake_exe.jpg`)** -> click **Run** -> blocked at Chunk 0 (`EXECUTABLE_MAGIC`).
2. **Weak-network drop & resume (`clean.jpg`)** -> click **Drop@32KB** -> pauses at `PARTIAL_DOWNLOAD` -> click **Resume** -> completes to `VERIFIED` with `tainted=true`.
3. **Polyglot JPEG (`polyglot.jpg`)** -> click **Run** -> blocked at EOF (`JPEG_TRAILING_PAYLOAD`) and auto-stored in the shared TTL intel cache. Click **Copy Hash** -> **Check Shared Intel**.
4. **Prompt injection hint (`prompt_inj.txt`)** -> click **Run** -> completes with `PROMPT_INJECTION_HINT` warning and `tainted=true`.

