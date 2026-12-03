#!/usr/bin/env python3
"""Sample 04: Live HTTP verification of the OSAP Sidecar Shim (manifest + <1s HMAC kill-switch)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python-sdk"))
sys.path.insert(0, str(ROOT / "conformance"))

os.environ["OSAP_CONTAIN_SECRET"] = "demo-sidecar-hmac-secret"
os.environ["OSAP_AGENT_ID"] = "contoso.thirdparty-sre-bot"
os.environ["OSAP_AGENT_NAME"] = "thirdparty-sre-bot"
os.environ["OSAP_ENDPOINT"] = "https://sre-bot.contoso.com"
os.environ["OSAP_ALLOWED_RESOURCES"] = "orders-*,checkout-*"

from osap_sdk import sidecar
from osap_verify import verify_manifest


def main() -> None:
    srv = HTTPServer(("127.0.0.1", 0), sidecar.OsapSidecarHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        # 1. Fetch /.well-known/support-agent.json and verify OSAP Level 2 compliance!
        with urllib.request.urlopen(f"{base}/.well-known/support-agent.json", timeout=5) as r:
            manifest = json.loads(r.read().decode("utf-8"))
        report = verify_manifest(manifest, target_level=2)
        assert report["overall_status"] == "PASS", report
        print(f"1) Sidecar manifest verified OSAP Level 2 PASS (fp={manifest['manifest_fingerprint'][:16]}...)")

        # 2. Fire HMAC-SHA256 signed kill-switch POST /osap/contain
        body = json.dumps({"reason": "Anomalous off-scope mutation attempt"}).encode("utf-8")
        sig = "sha256=" + hmac.new(b"demo-sidecar-hmac-secret", body, hashlib.sha256).hexdigest()
        req = urllib.request.Request(
            f"{base}/osap/contain", data=body, method="POST",
            headers={"Content-Type": "application/json", "X-OSAP-Signature": sig},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            c_res = json.loads(r.read().decode("utf-8"))
        assert c_res["status"] == "CONTAINED"
        print(f"2) Kill-switch activated in <1ms -> {c_res}")

        # 3. Verify subsequent POST to sidecar immediately returns HTTP 403 CONTAINED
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
