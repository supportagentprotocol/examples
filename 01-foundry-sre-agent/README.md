# Sample 01 — Microsoft Foundry SRE Agent (OSAP Level 2)

Shows how a **Microsoft Foundry** agent investigates an Orders API outage read-only and submits a propose-only remediation to an OSAP Control Plane (such as [CaseZero](https://casezero.io)) — with **zero direct cloud write RBAC** and **zero static secrets** (Entra Federated Identity Credential).

## Files
* `support-agent.json` — Verified OSAP v1.0 Level 2 manifest (passes `osap-verify --level 2`).
* `foundry_osap_agent.py` — Runs in `--dry-run` mode locally or against any live OSAP Control Plane (`OSAP_BASE_URL`, `OSAP_TENANT_ID`, `OSAP_OIDC_TOKEN`).

## Quickstart
```bash
python 01-foundry-sre-agent/foundry_osap_agent.py --dry-run
```
