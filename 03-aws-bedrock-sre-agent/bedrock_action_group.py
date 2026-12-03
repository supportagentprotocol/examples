#!/usr/bin/env python3
"""Sample 03: AWS Bedrock Action Group Lambda -> OSAP v1.0 Propose-Only Proxy (Zero Direct AWS Write)."""
from __future__ import annotations

import json
import re

CAP_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


def lambda_handler(event: dict, context=None) -> dict:
    """AWS Bedrock Action Group entrypoint enforcing OSAP Level 2 propose-only contract."""
    params = {p["name"]: p["value"] for p in (event.get("parameters") or [])}
    capability = str(params.get("capability") or "").strip()
    target = str(params.get("target_resource") or "").strip()
    if not CAP_RE.match(capability):
        return {
            "statusCode": 403,
            "body": {"error": "RAW_SHELL_FORBIDDEN", "detail": f"Invalid capability '{capability}'."},
        }
    proposal = {
        "agent_key": "bedrock-ecs-sre",
        "capability": capability,
        "target_resource": target,
        "arguments": {"desired_count": int(params.get("desired_count") or 4)},
        "rationale": str(params.get("rationale") or "ECS service CPU > 95% for 5m."),
        "rollback_plan": "Restore previous ECS desired_count via deterministic rollback token.",
        "self_approval_permitted": False,
    }
    return {
        "statusCode": 200,
        "body": {
            "forwarded_to": "osap.action.propose",
            "status": "pending_approval",
            "proposal": proposal,
        },
    }


if __name__ == "__main__":
    # 1. Raw AWS CLI attempt is rejected cleanly
    bad = lambda_handler({"parameters": [{"name": "capability", "value": "aws ecs update-service --force-new-deployment"}, {"name": "target_resource", "value": "ecs-orders-prod"}]})
    assert bad["statusCode"] == 403 and bad["body"]["error"] == "RAW_SHELL_FORBIDDEN"

    # 2. Typed capability proposal succeeds and queues for human approval
    good = lambda_handler({
        "parameters": [
            {"name": "capability", "value": "aws.ecs.scale_service"},
            {"name": "target_resource", "value": "ecs-orders-prod"},
            {"name": "desired_count", "value": "6"},
            {"name": "rationale", "value": "Peak checkout queue depth exceeded threshold."},
        ]
    })
    assert good["statusCode"] == 200 and good["body"]["proposal"]["self_approval_permitted"] is False
    print("AWS Bedrock Action Group OSAP Level 2 sample passed:")
    print(json.dumps(good["body"], indent=2))
