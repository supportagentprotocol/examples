# Sample 05 — Live Multi-Agent Split-Brain, Fencing & Kill-Switch Sandbox (Python + Node.js)

Spins up a **real local HTTP OSAP v1.0 Control Plane** and runs **two competing external agents** against it over real HTTP with per-agent HMAC-SHA256 signatures:

1. **Agent A** (`orders-sre`) acquires single-writer lease (`fence_version=1`) on `orders-api`.
2. **Agent B** (`rogue-bot`) tries to spoof Agent A's key → **`403 IDENTITY_OR_SCOPE_DENIED`**.
3. **Agent B** tries to race for the lock on `orders-api` → **`409 LOCK_CONFLICT`**.
4. **Agent B** attempts raw shell injection (`az containerapp delete`) → **`403 RAW_SHELL_FORBIDDEN`**.
5. **Agent A** submits a valid `osap.action.propose` → **`200 pending_approval (self_approval_permitted=false)`**.
6. Kill-switch contains Agent A → Agent A's next call receives **`403 CONTAINED`**, and a stale `fence_version=1` execution is rejected with **`409 STALE_FENCE`**.

## Run It
```bash
# Python 3.9+ (zero dependencies)
python 05-multi-agent-split-brain-sandbox/run_sandbox.py

# Node.js 20+ (zero dependencies)
node 05-multi-agent-split-brain-sandbox/run_sandbox.mjs
```
