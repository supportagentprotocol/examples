#!/usr/bin/env node
/**
 * Sample 05 (Node.js 20): Self-Contained Real HTTP OSAP v1.0 Control Plane + Per-Agent Signed Client.
 */
import http from "node:http";
import crypto from "node:crypto";
import assert from "node:assert/strict";

const SECRETS = { "checkout-sre": "ts-secret-a" };
let contained = false;

async function signedPost(baseUrl, path, agentKey, secret, payload) {
  const raw = JSON.stringify(payload);
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const sig = crypto.createHmac("sha256", secret).update(`${ts}.${raw}`, "utf8").digest("hex");
  const resp = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    redirect: "error",
    headers: {
      "Content-Type": "application/json",
      "X-OSAP-Agent": agentKey,
      "X-OSAP-Timestamp": ts,
      "X-OSAP-Nonce": nonce,
      "X-OSAP-Signature": `sha256=${sig}`,
    },
    body: raw,
  });
  return { status: resp.status, body: await resp.json() };
}

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = JSON.parse(raw || "{}");
    const ag = String(req.headers["x-osap-agent"] || "");
    const ts = String(req.headers["x-osap-timestamp"] || "");
    const sig = String(req.headers["x-osap-signature"] || "").replace(/^sha256=/, "");
    const sec = SECRETS[ag] || "";
    const expected = sec ? crypto.createHmac("sha256", sec).update(`${ts}.${raw}`, "utf8").digest("hex") : "";
    if (!sec || sig !== expected) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "AUTH_REQUIRED" }));
      return;
    }
    if (contained) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "CONTAINED" }));
      return;
    }
    if (String(body.capability || "").startsWith("kubectl ")) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "RAW_SHELL_FORBIDDEN" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, status: "pending_approval", self_approval_permitted: false, fence_version: 1 }));
  });
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
try {
  const base = `http://127.0.0.1:${port}`;

  const r1 = await signedPost(base, "/osap/v1/t1/actions/propose", "checkout-sre", "ts-secret-a", {
    agent_key: "checkout-sre",
    capability: "kubectl delete pod checkout-0",
    target_resource: "checkout-api",
    rationale: "reset",
    rollback_plan: "none",
  });
  assert.equal(r1.status, 403);
  assert.equal(r1.body.error, "RAW_SHELL_FORBIDDEN");
  console.log("1) Node.js raw CLI attempt blocked -> 403 RAW_SHELL_FORBIDDEN");

  const r2 = await signedPost(base, "/osap/v1/t1/actions/propose", "checkout-sre", "ts-secret-a", {
    agent_key: "checkout-sre",
    capability: "apps.restart_revision",
    target_resource: "checkout-api",
    arguments: { app_name: "checkout-api" },
    rationale: "HTTP 503 confirmed by live probe.",
    rollback_plan: "Shift traffic to prior healthy revision.",
  });
  assert.equal(r2.status, 200);
  assert.equal(r2.body.status, "pending_approval");
  assert.equal(r2.body.self_approval_permitted, false);
  console.log(`2) Node.js bounded proposal accepted -> status=${r2.body.status} self_approval=${r2.body.self_approval_permitted}`);

  contained = true;
  const r3 = await signedPost(base, "/osap/v1/t1/actions/propose", "checkout-sre", "ts-secret-a", {
    agent_key: "checkout-sre",
    capability: "apps.restart_revision",
    target_resource: "checkout-api",
    rationale: "retry",
    rollback_plan: "n/a",
  });
  assert.equal(r3.status, 403);
  assert.equal(r3.body.error, "CONTAINED");
  console.log("3) Kill-switch halted Node.js agent immediately -> 403 CONTAINED");
} finally {
  server.close();
}
