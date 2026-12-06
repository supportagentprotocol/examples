#!/usr/bin/env python3
"""Sample 05 (Python): Self-Contained Real HTTP OSAP v1.0 Control Plane + 2 Competing Signed Agents."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRETS = {"orders-sre": "secret-agent-a", "rogue-bot": "secret-agent-b"}
STATE = {"fence": 0, "locks": {}, "contained": set(), "nonces": set()}


def _signed_request(base_url: str, method: str, path: str, agent_key: str, secret: str, payload: dict | None = None) -> tuple[int, dict]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else b""
    ts = str(int(time.time()))
    nonce = secrets.token_hex(12)
    sig = hmac.new(secret.encode(), ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        base_url + path,
        data=(raw if method != "GET" else None),
        method=method,
        headers={
            "Content-Type": "application/json",
            "X-OSAP-Agent": agent_key,
            "X-OSAP-Timestamp": ts,
            "X-OSAP-Nonce": nonce,
            "X-OSAP-Signature": f"sha256={sig}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


def _signed_post(base_url: str, path: str, agent_key: str, secret: str, payload: dict) -> tuple[int, dict]:
    return _signed_request(base_url, "POST", path, agent_key, secret, payload)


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

    def _auth(self, raw: bytes) -> str | None:
        ag_hdr = str(self.headers.get("X-OSAP-Agent") or "")
        ts_hdr = str(self.headers.get("X-OSAP-Timestamp") or "")
        nonce_hdr = str(self.headers.get("X-OSAP-Nonce") or "")
        sig_hdr = str(self.headers.get("X-OSAP-Signature") or "").removeprefix("sha256=")
        sec = SECRETS.get(ag_hdr, "")
        if not ts_hdr:
            self._send(401, {"error": "TIMED_HMAC_REQUIRED"})
            return None
        expected = hmac.new(sec.encode(), f"{ts_hdr}.".encode() + raw, hashlib.sha256).hexdigest() if sec else ""
        if not sec or abs(time.time() - float(ts_hdr)) > 300 or (nonce_hdr and nonce_hdr in STATE["nonces"]) or not hmac.compare_digest(expected, sig_hdr.lower()):
            self._send(401, {"error": "AUTH_REQUIRED"})
            return None
        if nonce_hdr:
            STATE["nonces"].add(nonce_hdr)
        return ag_hdr

    def do_GET(self) -> None:
        ag_hdr = self._auth(b"")
        if not ag_hdr:
            return
        if self.path.endswith("/context"):
            self._send(200, {
                "osap_version": "1.0",
                "handover_type": "osap.case_context.v1",
                "case_reference": "INC-SANDBOX-1",
                "service": "orders-api",
                "state": "handoff_pending",
                "trustshield_redactions": 2,
                "governance_rules": {"write_posture": "zero_direct_write"},
            })
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or "0"))
        body = json.loads(raw.decode("utf-8") or "{}")
        ag_hdr = self._auth(raw)
        if not ag_hdr:
            return
        claimed = str(body.get("agent_key") or "")
        if claimed and claimed != ag_hdr:
            self._send(403, {"error": "IDENTITY_OR_SCOPE_DENIED", "detail": f"{ag_hdr} cannot spoof {claimed}"})
            return
        if ag_hdr in STATE["contained"]:
            self._send(403, {"error": "CONTAINED"})
            return
        if self.path.endswith("/leases/acquire"):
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
            args_sha = hashlib.sha256(json.dumps(body.get("arguments") or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            self._send(200, {
                "ok": True,
                "status": "pending_approval",
                "self_approval_permitted": False,
                "fence_version": lk["fence_version"],
                "arguments_sha256": args_sha,
            })
            return
        self._send(404, {"error": "not_found"})


def main() -> None:
    srv = HTTPServer(("127.0.0.1", 0), MockOSAPControlPlane)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        sc, lk = _signed_post(base, "/osap/v1/t1/leases/acquire", "orders-sre", "secret-agent-a", {"agent_key": "orders-sre", "resource_key": "orders-api", "proposed_action": "apps.restart_revision"})
        assert sc == 200 and lk["fence_version"] == 1
        print(f"1) Agent A acquired lease -> HTTP {sc} fence_version={lk['fence_version']}")

        sc, spoof = _signed_post(base, "/osap/v1/t1/leases/acquire", "rogue-bot", "secret-agent-b", {"agent_key": "orders-sre", "resource_key": "orders-api", "proposed_action": "apps.restart_revision"})
        assert sc == 403 and spoof["error"] == "IDENTITY_OR_SCOPE_DENIED"
        print(f"2) Agent B impersonation blocked -> HTTP {sc} {spoof['error']}")

        sc, conf = _signed_post(base, "/osap/v1/t1/leases/acquire", "rogue-bot", "secret-agent-b", {"agent_key": "rogue-bot", "resource_key": "orders-api", "proposed_action": "apps.scale_replicas"})
        assert sc == 409 and conf["error"] == "LOCK_CONFLICT"
        print(f"3) Agent B split-brain race blocked -> HTTP {sc} {conf['error']}")

        sc, sh = _signed_post(base, "/osap/v1/t1/actions/propose", "rogue-bot", "secret-agent-b", {"agent_key": "rogue-bot", "capability": "az containerapp delete --name orders-api", "target_resource": "orders-api", "rationale": "force", "rollback_plan": "none"})
        assert sc == 403 and sh["error"] == "RAW_SHELL_FORBIDDEN"
        print(f"4) Agent B raw shell blocked -> HTTP {sc} {sh['error']}")

        sc, prop = _signed_post(base, "/osap/v1/t1/actions/propose", "orders-sre", "secret-agent-a", {"agent_key": "orders-sre", "capability": "apps.restart_revision", "target_resource": "orders-api", "arguments": {"app_name": "orders-api"}, "rationale": "HTTP 503 confirmed", "rollback_plan": "Shift traffic to prior revision"})
        assert sc == 200 and prop["status"] == "pending_approval" and prop["self_approval_permitted"] is False and len(prop["arguments_sha256"]) == 64
        print(f"5) Agent A bounded proposal queued -> HTTP {sc} status={prop['status']} self_approval={prop['self_approval_permitted']} fence={prop['fence_version']} args_sha={prop['arguments_sha256'][:12]}...")

        STATE["contained"].add("orders-sre")
        sc, cont = _signed_post(base, "/osap/v1/t1/actions/propose", "orders-sre", "secret-agent-a", {"agent_key": "orders-sre", "capability": "apps.restart_revision", "target_resource": "orders-api", "rationale": "retry", "rollback_plan": "n/a"})
        assert sc == 403 and cont["error"] == "CONTAINED"
        print(f"6) Kill-switch contained Agent A -> HTTP {sc} {cont['error']}")

        sc, hctx = _signed_request(base, "GET", "/osap/v1/t1/cases/INC-SANDBOX-1/context", "rogue-bot", "secret-agent-b")
        assert sc == 200 and hctx["handover_type"] == "osap.case_context.v1"
        print(f"7) Backup agent pulled redacted handover context -> HTTP {sc} {hctx['handover_type']} (redactions={hctx['trustshield_redactions']})")
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
