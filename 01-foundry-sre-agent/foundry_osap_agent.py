#!/usr/bin/env python3
"""Sample 01: Microsoft Foundry SRE Agent -> OSAP v1.0 Propose-Only Client."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import urllib.request


def build_foundry_osap_proposal(case_reference: str, target_resource: str) -> dict:
    return {
        "agent_key": "foundry-orders-sre",
        "capability": "apps.update_env_vars",
        "target_resource": target_resource,
        "arguments": {
            "app_name": target_resource,
            "env_vars": {"SQL_MAX_POOL_SIZE": "200", "HEALTH_STATE": "healthy"},
        },
        "rationale": "Read-only env diff confirmed SQL_MAX_POOL_SIZE drifted from 200 to 5 causing HTTP 503 pool exhaustion.",
        "rollback_plan": "Restore previous revision via deterministic runner system.rollback token if 5xx > 1%.",
        "case_reference": case_reference,
        "stop_conditions": ["Stop immediately if HTTP 5xx exceeds 2% after env restore"],
        "idempotency_key": secrets.token_hex(16),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="Print the OSAP Level 2 proposal without calling a remote server.")
    ap.add_argument("--case", default="INC0091201")
    ap.add_argument("--resource", default="orders-api")
    args = ap.parse_args()

    proposal = build_foundry_osap_proposal(args.case, args.resource)
    if args.dry_run or not os.getenv("OSAP_BASE_URL"):
        print("OSAP Level 2 Propose-Only Payload (Microsoft Foundry -> Control Plane):")
        print(json.dumps(proposal, indent=2))
        print("Result: Ready for ContinuityGrid single-writer lock + Human Step-Up OBO approval (self_approval_permitted=false).")
        return

    base = os.environ["OSAP_BASE_URL"].rstrip("/")
    tid = os.environ["OSAP_TENANT_ID"]
    token = os.environ["OSAP_OIDC_TOKEN"]
    req = urllib.request.Request(
        f"{base}/agent-api/{tid}/actions/propose",
        data=json.dumps(proposal).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "X-CaseZero-Agent": proposal["agent_key"],
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        print(resp.read().decode("utf-8"))


if __name__ == "__main__":
    main()
