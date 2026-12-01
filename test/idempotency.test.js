"use strict";

// The automatic idempotency key end to end: createConnector, a tools/call,
// and the header a fake host API actually receives.

const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const { z } = require("zod");
const { createConnector, defineTool, HOOKS, CREATE, UPDATE } = require("..");

const quiet = { log() {}, error() {} };
const fakeDb = { query: async () => [[]] };
const hooks = {
  ...Object.fromEntries(HOOKS.map((h) => [h, async () => null])),
  verifyToken: async (token) => (token.startsWith("user-") ? { user: { id: token.slice(5) }, sessionId: 1 } : null),
};

function listen(app) {
  return new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
}

const schema = { amount: z.number(), note: z.string().optional(), meta: z.object({ a: z.number(), b: z.number() }).optional() };
const tools = [
  defineTool({ name: "read_it", description: "r", handler: async (_a, { api, idempotencyKey }) => ({ key: idempotencyKey ?? null, out: await api("GET", "/api/echo") }) }),
  defineTool({ name: "create_it", description: "c", schema, annotations: CREATE, handler: async (a, { api, idempotencyKey }) => ({ key: idempotencyKey, out: await api("POST", "/api/echo", { body: a }) }) }),
  defineTool({ name: "update_it", description: "u", schema, annotations: UPDATE, handler: async (a, { api, idempotencyKey }) => ({ key: idempotencyKey ?? null, out: await api("PUT", "/api/echo", { body: a }) }) }),
  defineTool({ name: "update_keyed", description: "u", schema, annotations: UPDATE, idempotency: true, handler: async (a, { api }) => ({ out: await api("PUT", "/api/echo", { body: a }) }) }),
  defineTool({ name: "create_two", description: "c", schema, annotations: CREATE, handler: async (a, { api }) => [await api("POST", "/api/echo", { body: a }), await api("POST", "/api/echo", { body: a })] }),
  defineTool({ name: "create_own", description: "c", schema, annotations: CREATE, handler: async (a, { api }) => ({ out: await api("POST", "/api/echo", { body: a, headers: { "Idempotency-Key": "tool-made" } }) }) }),
];

async function withStack(extra, fn) {
  const host = express();
  host.all("/api/echo", (req, res) => res.json({ headers: req.headers }));
  const hostServer = await listen(host);
  const connector = createConnector({
    db: fakeDb,
    hooks,
    tools,
    server: { name: "demo" },
    api: { base: `http://127.0.0.1:${hostServer.address().port}` },
    activity: false,
    logger: quiet,
    ...extra,
  });
  const app = express();
  app.use("/mcp", connector.mcpRouter);
  const server = await listen(app);
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (token, body) => (await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body) })).json();
  const call = async (name, args, token = "user-7") => {
    const out = await post(token, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } });
    assert.ok(!out.result.isError, out.result.content[0].text);
    return JSON.parse(out.result.content[0].text);
  };
  try {
    await fn({ call, post });
  } finally {
    await new Promise((r) => server.close(r));
    await new Promise((r) => hostServer.close(r));
  }
}

test("a create sends Idempotency-Key: the same for a retry, another for another user or other content", async () => {
  await withStack({}, async ({ call }) => {
    const a = await call("create_it", { amount: 5, meta: { a: 1, b: 2 }, reason: "first wording" });
    const key = a.out.headers["idempotency-key"];
    assert.match(key, /^mcp-[0-9a-f]{48}$/);
    assert.equal(a.key, key, "ctx.idempotencyKey is the key that was sent");
    // a retry: the model rewords `reason` and reorders the arguments
    const b = await call("create_it", { reason: "second wording", meta: { b: 2, a: 1 }, amount: 5 });
    assert.equal(b.out.headers["idempotency-key"], key);
    assert.notEqual((await call("create_it", { amount: 6, meta: { a: 1, b: 2 } })).out.headers["idempotency-key"], key);
    assert.notEqual((await call("create_it", { amount: 5, meta: { a: 1, b: 2 } }, "user-8")).out.headers["idempotency-key"], key);
    assert.equal(a.out.headers.authorization, "Bearer user-7");
  });
});

test("reads and idempotent updates send no key unless the tool asks for one", async () => {
  await withStack({}, async ({ call }) => {
    const r = await call("read_it", {});
    assert.equal(r.out.headers["idempotency-key"], undefined);
    assert.equal(r.key, null);
    const u = await call("update_it", { amount: 5 });
    assert.equal(u.out.headers["idempotency-key"], undefined);
    assert.equal(u.key, null);
    assert.match((await call("update_keyed", { amount: 5 })).out.headers["idempotency-key"], /^mcp-[0-9a-f]{48}$/);
  });
});

test("two writes in one call get two keys, the same two on a retry; a tool's own header wins", async () => {
  await withStack({}, async ({ call }) => {
    const first = (await call("create_two", { amount: 1 })).map((x) => x.headers["idempotency-key"]);
    assert.notEqual(first[0], first[1]);
    assert.deepEqual((await call("create_two", { amount: 1 })).map((x) => x.headers["idempotency-key"]), first);
    assert.equal((await call("create_own", { amount: 1 })).out.headers["idempotency-key"], "tool-made");
  });
});

test("two calls in one batch do not share a key or a counter", async () => {
  await withStack({}, async ({ post }) => {
    const one = (args, id) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "create_it", arguments: args } });
    const out = await post("user-7", [one({ amount: 1 }, 1), one({ amount: 2 }, 2), one({ amount: 1 }, 3)]);
    const keys = out.sort((x, y) => x.id - y.id).map((o) => JSON.parse(o.result.content[0].text).out.headers["idempotency-key"]);
    assert.equal(keys[0], keys[2]);
    assert.notEqual(keys[0], keys[1]);
  });
});

test("the header can be renamed or turned off, and the key's prefix and separator set", async () => {
  await withStack({ idempotency: { header: "X-Request-Key", prefix: "shop", separator: "_" } }, async ({ call }) => {
    const a = await call("create_it", { amount: 5 });
    assert.match(a.out.headers["x-request-key"], /^shop_[0-9a-f]{48}$/);
    assert.equal(a.out.headers["idempotency-key"], undefined);
  });
  await withStack({ idempotency: { header: false } }, async ({ call }) => {
    const a = await call("create_it", { amount: 5 });
    assert.equal(a.out.headers["idempotency-key"], undefined);
    assert.match(a.key, /^mcp-[0-9a-f]{48}$/, "the key is still there for a tool that sends it in the body");
  });
  assert.throws(() => createConnector({ db: fakeDb, hooks, tools, server: { name: "demo" }, idempotency: { separator: " " } }), /separator/);
});
