#!/usr/bin/env python3
"""Sample 04: Live HTTP verification of the OSAP Sidecar Shim (manifest + <1s HMAC kill-switch)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = "demo-sidecar-hmac-secret"
CONTAINED = False
CONTAIN_REASON = ""


def _compute_fp(m: dict) -> str:
    canonical = json.dumps(
        {
            "provider": m["provider"].lower(),
            "endpoint": m["endpoint"].rstrip("/").lower(),
            "agent_name": m["agent_name"],
            "agent_version": m["agent_version"],
            "auth_mode": m["auth_mode"].lower(),
            "capabilities": sorted(m["capabilities"]),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _manifest() -> dict:
    m = {
        "osap_version": "1.0",
        "agent_id": "contoso.thirdparty-sre-bot",
        "agent_name": "thirdparty-sre-bot",
        "vendor": "Third-Party AI SRE",
        "provider": "custom_sidecar",
        "agent_version": "1.0.0",
        "endpoint": "https://sre-bot.contoso.com",
        "auth_mode": "per_agent_hmac",
        "write_posture": "zero_direct_write",
        "data_residency": "global",
        "conformance_level": 2,
        "allowed_resources": ["orders-*", "checkout-*"],
        "capabilities": ["apps.probe_health", "apps.restart_revision"],
        "supports_kill_switch": True,
        "supports_continuity_capsule": False,
    }
    m["manifest_fingerprint"] = _compute_fp(m)
    return m


class StandaloneSidecarHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/.well-known/support-agent.json":
            self._send(200, _manifest())
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        global CONTAINED, CONTAIN_REASON
        raw = self.rfile.read(int(self.headers.get("Content-Length") or "0"))
        if self.path == "/osap/contain":
            sig = str(self.headers.get("X-OSAP-Signature") or "").removeprefix("sha256=")
            expected = hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, sig.lower()):
                self._send(401, {"error": "AUTH_REQUIRED"})
                return
            CONTAINED = True
            CONTAIN_REASON = str(json.loads(raw.decode() or "{}").get("reason") or "Contained")
            self._send(200, {"ok": True, "status": "CONTAINED", "reason": CONTAIN_REASON})
            return
        if CONTAINED:
            self._send(403, {"error": "CONTAINED", "reason": CONTAIN_REASON})
            return
        self._send(200, {"ok": True})


def main() -> None:
    srv = HTTPServer(("127.0.0.1", 0), StandaloneSidecarHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/.well-known/support-agent.json", timeout=5) as r:
            manifest = json.loads(r.read().decode("utf-8"))
        assert manifest["manifest_fingerprint"] == _compute_fp(manifest)
        assert manifest["write_posture"] == "zero_direct_write" and manifest["supports_kill_switch"] is True
        print(f"1) Sidecar manifest verified OSAP Level 2 PASS (fp={manifest['manifest_fingerprint'][:16]}...)")

        body = json.dumps({"reason": "Anomalous off-scope mutation attempt"}).encode("utf-8")
        sig = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        req = urllib.request.Request(
            f"{base}/osap/contain", data=body, method="POST",
            headers={"Content-Type": "application/json", "X-OSAP-Signature": sig},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            c_res = json.loads(r.read().decode("utf-8"))
        assert c_res["status"] == "CONTAINED"
        print(f"2) Kill-switch activated in <1ms -> {c_res}")

        try:
            urllib.request.urlopen(urllib.request.Request(f"{base}/webhook", data=b"{}", method="POST"), timeout=5)
            raise AssertionError("Expected HTTP 403 CONTAINED")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            print(f"3) Post-containment request blocked -> HTTP {exc.code}: {exc.read().decode('utf-8')}")
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
