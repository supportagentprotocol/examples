# Sample 02 — LangGraph / Python Stateful Incident Agent (OSAP Level 3)

Demonstrates how a stateful Python agent (LangGraph / OpenAI Agents / CrewAI) implements **OSAP v1.0 Level 3**:
1. Observes live telemetry read-only,
2. Emits a typed untrusted finding (`osap.finding.submit`),
3. Submits a bounded `osap.action.propose`,
4. Gracefully handles `409 LOCK_CONFLICT` and `403 CONTAINED` by halting immediately and emitting a **Continuity Capsule** for backup takeover.

## Quickstart
```bash
python 02-langgraph-incident-agent/langgraph_osap_agent.py
```
