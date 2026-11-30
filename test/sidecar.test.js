"use strict";

// The sidecar shape end to end, without a database: createConnector wired to
// createHttpHooks, a fake host app answering the hooks AND the API route the
// tool calls. verifyToken and ctx.api both cross HTTP to the host.

const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const { createConnector, createHttpHooks, defineTool, SECRET_HEADER } = require("..");

const SECRET = "k".repeat(48);
const quiet = { log() {}, error() {} };
const fakeDb = { query: async () => [[]] };

function listen(app) {
  return new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
}

async function withSidecar({ hostDown = false } = {}, fn) {
  const host = express();
  host.use(express.json());
  host.post("/internal/mcp-hooks/:hook", (req, res) => {
    if (hostDown) return res.status(502).json({ error: "bad gateway" });
    if (req.get(SECRET_HEADER) !== SECRET) return res.status(403).json({ error: "bad secret" });
    if (req.params.hook === "verifyToken") {
      return res.json({ result: req.body.token === "good" ? { user: { id: 5, name: "Sara" }, sessionId: 1, userAgent: "MCP: Claude" } : null });
    }
    return res.status(404).json({ error: "unknown hook" });
  });
  host.get("/api/me", (req, res) => {
    if (req.get("authorization") !== "Bearer good") return res.status(401).json({ error: "no" });
    res.json({ id: 5, name: "Sara", from: "host" });
  });
  const hostServer = await listen(host);
  const hostBase = `http://127.0.0.1:${hostServer.address().port}`;
  let sideServer;
  try {
    const connector = createConnector({
      db: fakeDb,
      hooks: createHttpHooks({ base: `${hostBase}/internal/mcp-hooks`, secret: SECRET }),
      tools: [defineTool({ name: "whoami", description: "who", handler: async (_a, { api }) => api("GET", "/api/me") })],
      server: { name: "demo" },
      api: { base: hostBase },
      activity: false,
      logger: quiet,
    });
    const side = express();
    side.use(connector.oauthRouter);
    side.use("/mcp", connector.mcpRouter);
    sideServer = await listen(side);
    await fn(`http://127.0.0.1:${sideServer.address().port}`);
  } finally {
    if (sideServer) await new Promise((r) => sideServer.close(r));
    await new Promise((r) => hostServer.close(r));
  }
}

const rpc = (base, token, body) =>
  fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body) });

test("a tool call verifies the token on the host and reaches the host's API with it", async () => {
  await withSidecar({}, async (base) => {
    const r = await rpc(base, "good", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "whoami", arguments: {} } });
    assert.equal(r.status, 200);
    const out = await r.json();
    assert.ok(!out.result.isError, out.result.content[0].text);
    assert.deepEqual(JSON.parse(out.result.content[0].text), { id: 5, name: "Sara", from: "host" });
  });
});

test("a token the host rejects is 401; a host that is down is 503", async () => {
  await withSidecar({}, async (base) => {
    assert.equal((await rpc(base, "bad", { jsonrpc: "2.0", id: 1, method: "ping" })).status, 401);
  });
  await withSidecar({ hostDown: true }, async (base) => {
    assert.equal((await rpc(base, "good", { jsonrpc: "2.0", id: 1, method: "ping" })).status, 503);
  });
});
