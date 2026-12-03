#!/usr/bin/env node
/**
 * Sample 05 (Node.js 20): Real HTTP OSAP v1.0 Control Plane + @supportagentprotocol/sdk Client.
 */
import http from "node:http";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import { OSAPClient } from "../../typescript-sdk/dist/index.mjs";

const SECRETS = { "checkout-sre": "ts-secret-a" };
let contained = false;

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = JSON.parse(raw || "{}");
    const ag = String(req.headers["x-casezero-agent"] || "");
    const ts = String(req.headers["x-casezero-timestamp"] || "");
    const sig = String(req.headers["x-casezero-signature"] || "").replace(/^sha256=/, "");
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
  const client = new OSAPClient({
    baseUrl: `http://127.0.0.1:${port}`,
    tenantId: "t1",
    agentKey: "checkout-sre",
    hmacSecret: "ts-secret-a",
  });

  // 1. Raw CLI blocked
  await assert.rejects(
    () => client.proposeAction({ capability: "kubectl delete pod checkout-0", targetResource: "checkout-api", rationale: "reset", rollbackPlan: "none" }),
    /RAW_SHELL_FORBIDDEN/,
  );
  console.log("1) Node.js raw CLI attempt blocked -> 403 RAW_SHELL_FORBIDDEN");

  // 2. Valid bounded proposal -> pending_approval (no self-approval)
  const prop = await client.proposeAction({
    capability: "apps.restart_revision",
    targetResource: "checkout-api",
    arguments: { app_name: "checkout-api" },
    rationale: "HTTP 503 confirmed by live probe.",
    rollbackPlan: "Shift traffic to prior healthy revision.",
  });
  assert.equal(prop.status, "pending_approval");
  assert.equal(prop.self_approval_permitted, false);
  console.log(`2) Node.js bounded proposal accepted -> status=${prop.status} self_approval=${prop.self_approval_permitted}`);

  // 3. Kill-switch halts client immediately
  contained = true;
  await assert.rejects(
    () => client.proposeAction({ capability: "apps.restart_revision", targetResource: "checkout-api", rationale: "retry", rollbackPlan: "n/a" }),
    /CONTAINED/,
  );
  assert.equal(client.contained, true);
  console.log("3) Kill-switch halted Node.js OSAPClient immediately (client.contained=true)");
} finally {
  server.close();
}
