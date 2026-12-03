#!/usr/bin/env python3
"""Sample 05 (Python): Real HTTP OSAP v1.0 Control Plane + 2 Competing Signed Agents."""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python-sdk"))

from osap_sdk import ContainedError, LockConflictError, OSAPClient, OSAPError, RawShellForbiddenError

SECRETS = {"orders-sre": "secret-agent-a", "rogue-bot": "secret-agent-b"}
STATE = {"fence": 0, "locks": {}, "contained": set()}


class MockOSAPControlPlane(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or "0"))
        body = json.loads(raw.decode("utf-8") or "{}")
        ag_hdr = str(self.headers.get("X-CaseZero-Agent") or "")
        ts_hdr = str(self.headers.get("X-CaseZero-Timestamp") or "")
        sig_hdr = str(self.headers.get("X-CaseZero-Signature") or "").removeprefix("sha256=")
        sec = SECRETS.get(ag_hdr, "")
        expected = hmac.new(sec.encode(), f"{ts_hdr}.".encode() + raw, hashlib.sha256).hexdigest() if sec else ""
        if not sec or not hmac.compare_digest(expected, sig_hdr.lower()):
            self._send(401, {"error": "AUTH_REQUIRED"})
            return
        claimed = str(body.get("agent_key") or "")
        if claimed and claimed != ag_hdr:
            self._send(403, {"error": "IDENTITY_OR_SCOPE_DENIED", "detail": f"{ag_hdr} cannot spoof {claimed}"})
            return
        if ag_hdr in STATE["contained"]:
            self._send(403, {"error": "CONTAINED"})
            return
        if self.path.endswith("/locks/acquire"):
            rk = body["resource_key"]
            cur = STATE["locks"].get(rk)
            if cur and cur["agent_key"] != ag_hdr:
                self._send(409, {"error": "LOCK_CONFLICT", "holder": cur["agent_key"], "fence_version": cur["fence_version"]})
                return
            STATE["fence"] += 1
            lk = {"agent_key": ag_hdr, "resource_key": rk, "fence_version": STATE["fence"], "disposition": "GRANTED"}
            STATE["locks"][rk] = lk
            self._send(200, lk)
            return
        if self.path.endswith("/actions/propose"):
            cap = str(body.get("capability") or "")
            if any(cap.lower().startswith(p) for p in ("az ", "kubectl ", "rm ", "bash ")) or ";" in cap:
                self._send(403, {"error": "RAW_SHELL_FORBIDDEN"})
                return
            lk = STATE["locks"].get(body.get("target_resource"))
            if not lk or lk["agent_key"] != ag_hdr:
                self._send(409, {"error": "LOCK_CONFLICT"})
                return
            self._send(200, {"ok": True, "status": "pending_approval", "self_approval_permitted": False, "fence_version": lk["fence_version"]})
            return
        self._send(404, {"error": "not_found"})


def main() -> None:
    srv = HTTPServer(("127.0.0.1", 0), MockOSAPControlPlane)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        agent_a = OSAPClient(base_url=base, tenant_id="t1", agent_key="orders-sre", hmac_secret="secret-agent-a")
        agent_b = OSAPClient(base_url=base, tenant_id="t1", agent_key="rogue-bot", hmac_secret="secret-agent-b")

        lk = agent_a.acquire_lease("orders-api", "apps.restart_revision", "INC0050001")
        print(f"1) Agent A acquired lease -> fence_version={lk['fence_version']}")

        try:
            agent_b.acquire_lease("orders-api", "apps.scale_replicas", "INC0050001")
            raise AssertionError("Expected LockConflictError")
        except LockConflictError as exc:
            print(f"2) Agent B race blocked -> HTTP {exc.status_code} {exc.code}")

        try:
            agent_b.propose_action(capability="az containerapp delete --name orders-api", target_resource="orders-api", rationale="force", rollback_plan="none")
            raise AssertionError("Expected RawShellForbiddenError")
        except RawShellForbiddenError as exc:
            print(f"3) Agent B raw shell blocked -> HTTP {exc.status_code} {exc.code}")

        prop = agent_a.propose_action(capability="apps.restart_revision", target_resource="orders-api", arguments={"app_name": "orders-api"}, rationale="HTTP 503 confirmed", rollback_plan="Shift traffic to prior revision")
        assert prop["status"] == "pending_approval" and prop["self_approval_permitted"] is False
        print(f"4) Agent A proposal queued -> status={prop['status']} self_approval={prop['self_approval_permitted']} fence={prop['fence_version']}")

        STATE["contained"].add("orders-sre")
        try:
            agent_a.propose_action(capability="apps.restart_revision", target_resource="orders-api", rationale="retry", rollback_plan="n/a")
            raise AssertionError("Expected ContainedError")
        except ContainedError as exc:
            assert agent_a.contained is True
            print(f"5) Kill-switch contained Agent A -> HTTP {exc.status_code} {exc.code} (client.contained={agent_a.contained})")
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
