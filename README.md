# Support Agent Protocol — Runnable Agent Examples

Copy-paste, zero-dependency runnable **agent-side** examples showing how **Microsoft Foundry**, **LangGraph / OpenAI**, **AWS Bedrock**, and **third-party SRE webhooks** become **OSAP v1.0 Level 2/3 compliant** in minutes.

## Sample Catalog

| Sample | Stack | What It Proves | Run Command |
|---|---|---|---|
| [`01-foundry-sre-agent`](01-foundry-sre-agent/) | **Microsoft Foundry** (Entra FIC / MCP) | Zero-direct-write Foundry SRE agent submitting typed findings & bounded `osap.action.propose` proposals. | `python 01-foundry-sre-agent/foundry_osap_agent.py --dry-run` |
| [`02-langgraph-incident-agent`](02-langgraph-incident-agent/) | **LangGraph / OpenAI** (Python) | Stateful triage → propose → `403 CONTAINED` Continuity Capsule handoff loop. | `python 02-langgraph-incident-agent/langgraph_osap_agent.py` |
| [`03-aws-bedrock-sre-agent`](03-aws-bedrock-sre-agent/) | **AWS Bedrock Agent** (STS WebIdentity) | Bedrock Lambda Action Group forwarding bounded proposals to an OSAP Control Plane (zero static IAM keys, zero raw CLI). | `python 03-aws-bedrock-sre-agent/bedrock_action_group.py` |
| [`04-third-party-webhook-sidecar`](04-third-party-webhook-sidecar/) | **3rd-Party Webhook / Legacy Bot** (Sidecar) | Wrapping *any* webhook/REST SRE bot with the OSAP Sidecar for `/.well-known/support-agent.json` + `<1s` timed HMAC kill-switch (rejecting untimed & replayed requests). | `python 04-third-party-webhook-sidecar/run_sidecar_demo.py` |

## Verify Every Sample Manifest

```bash
python ../conformance/osap_verify.py manifest 01-foundry-sre-agent/support-agent.json --level 2
python ../conformance/osap_verify.py manifest 02-langgraph-incident-agent/support-agent.json --level 3
python ../conformance/osap_verify.py manifest 03-aws-bedrock-sre-agent/support-agent.json --level 2
```
