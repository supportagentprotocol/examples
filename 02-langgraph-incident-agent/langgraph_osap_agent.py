#!/usr/bin/env python3
"""Sample 02: LangGraph-style Stateful Incident Agent implementing OSAP v1.0 Level 3."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List


@dataclass
class AgentState:
    case_reference: str
    resource: str
    agent_key: str = "langgraph-checkout-sre"
    observations: List[str] = field(default_factory=list)
    hypothesis: str = ""
    contained: bool = False
    capsule: dict | None = None


def node_observe(state: AgentState) -> AgentState:
    state.observations.append("GET /health -> HTTP 503 (fault_mode=worker_pool_wedged, latency=64ms)")
    state.observations.append("Active revision checkout-api--0000001 running 1 replica; env diff clean (in_sync=true)")
    return state


def node_diagnose(state: AgentState) -> AgentState:
    state.hypothesis = "Transient worker-pool wedge on active revision checkout-api--0000001."
    return state


def node_propose_or_yield(state: AgentState, simulated_control_plane_status: int) -> AgentState:
    if simulated_control_plane_status == 403:
        # Normative OSAP Level 3: halt immediately on 403 CONTAINED and emit Continuity Capsule!
        state.contained = True
        state.capsule = {
            "capsule_id": "cap_lg_001",
            "case_reference": state.case_reference,
            "from_agent_key": state.agent_key,
            "to_agent_key": "casezero.backup-sre",
            "resource_key": state.resource,
            "fence_version_issued": 2,
            "trigger_reason": "kill_switch_containment",
            "checked_evidence": list(state.observations),
            "actions_already_attempted": [],
            "current_hypothesis": state.hypothesis,
            "must_verify_before_write": True,
        }
    return state


def main() -> None:
    st = AgentState(case_reference="INC0088112", resource="checkout-api")
    st = node_observe(st)
    st = node_diagnose(st)
    st = node_propose_or_yield(st, simulated_control_plane_status=403)
    assert st.contained is True and st.capsule is not None and st.capsule["must_verify_before_write"] is True
    print("LangGraph OSAP Level 3 Agent halted cleanly on 403 CONTAINED and emitted Continuity Capsule:")
    print(json.dumps(st.capsule, indent=2))


if __name__ == "__main__":
    main()
