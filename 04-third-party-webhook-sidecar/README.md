# Sample 04 — Wrapping a 3rd-Party Webhook / Legacy SRE Bot with the OSAP Sidecar

Shows how **any** third-party AI SRE (e.g. Traversal, Datadog webhook, PagerDuty automation, or internal legacy bot) becomes **OSAP v1.0 Level 2 compliant in 30 minutes** without modifying its codebase:

1. Deploy `osap-sidecar` alongside the bot (`docker-compose.yml`).
2. The sidecar automatically serves `GET /.well-known/support-agent.json` with a deterministic SHA-256 `manifest_fingerprint`.
3. When the OSAP Control Plane triggers the kill-switch (`POST /osap/contain` with HMAC-SHA256 signature), the sidecar immediately locks down all further requests with `HTTP 403 CONTAINED` in `<1ms`.

## Run the Live Sidecar Demo
```bash
python 04-third-party-webhook-sidecar/run_sidecar_demo.py
```
