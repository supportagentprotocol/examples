# Sample 03 — AWS Bedrock Agent Action Group (OSAP Level 2)

Shows how an **AWS Bedrock Agent** (using AWS STS WebIdentity — zero static IAM keys) maps its Action Group Lambda handler into a propose-only `osap.action.propose` call instead of calling `ecs:UpdateService` directly.

## Quickstart
```bash
python 03-aws-bedrock-sre-agent/bedrock_action_group.py
```
