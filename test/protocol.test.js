"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { z } = require("zod");
const { handleMessage, handleBody, ERR, MAX_TEXT_CHARS, LATEST_VERSION } = require("../lib/protocol");

const echo = {
  name: "echo",
  title: "Echo",
  description: "echo",
  inputSchema: z.object({ n: z.number().int() }).strict(),
  annotations: { readOnlyHint: true },
  handler: async (args, ctx) => ({ n: args.n, user: ctx.user.id }),
};
const boom = {
  name: "boom",
  title: "Boom",
  description: "fails",
  inputSchema: z.object({}).strict(),
  annotations: {},
  handler: async () => {
    const e = new Error("internal detail");
    e.toolMessage = "Forbidden: nope";
    throw e;
  },
};
const big = {
  name: "big",
  title: "Big",
  description: "big",
  inputSchema: z.object({}).strict(),
  annotations: {},
  handler: async () => "x".repeat(MAX_TEXT_CHARS + 10),
};
const opts = { tools: [echo, boom, big], ctx: { user: { id: 7 } } };

test("initialize echoes a supported protocol version and falls back otherwise", async () => {
  const r = await handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } }, opts);
  assert.equal(r.result.protocolVersion, "2025-03-26");
  assert.ok(r.result.capabilities.tools);
  assert.equal(r.result.serverInfo.name, "mcp-connector");

  const r2 = await handleMessage({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } }, opts);
  assert.equal(r2.result.protocolVersion, LATEST_VERSION);
});

test("notifications get no response", async () => {
  assert.equal(await handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" }, opts), null);
  assert.equal(await handleBody({ jsonrpc: "2.0", method: "notifications/initialized" }, opts), null);
});

test("tools/list returns JSON Schemas of type object", async () => {
  const r = await handleMessage({ jsonrpc: "2.0", id: 3, method: "tools/list" }, opts);
  const t = r.result.tools.find((x) => x.name === "echo");
  assert.equal(t.inputSchema.type, "object");
  assert.equal(t.inputSchema.properties.n.type, "integer");
  assert.equal(t.inputSchema.$schema, undefined);
  assert.deepEqual(t.annotations, { readOnlyHint: true });
});

test("tools/call validates arguments and passes ctx", async () => {
  const ok = await handleMessage({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "echo", arguments: { n: 2 } } }, opts);
  assert.equal(ok.result.isError, false);
  assert.deepEqual(JSON.parse(ok.result.content[0].text), { n: 2, user: 7 });

  const bad = await handleMessage({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "echo", arguments: { n: "x" } } }, opts);
  assert.equal(bad.result.isError, true);
  assert.match(bad.result.content[0].text, /Invalid arguments/);

  const extra = await handleMessage({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "echo", arguments: { n: 1, z: 1 } } }, opts);
  assert.equal(extra.result.isError, true);
});

test("a tool failure is an isError result carrying only the tool message", async () => {
  const r = await handleMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "boom" } }, opts);
  assert.equal(r.result.isError, true);
  assert.equal(r.result.content[0].text, "Forbidden: nope");
});

test("unknown tool and unknown method are protocol errors", async () => {
  const t = await handleMessage({ jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "nope" } }, opts);
  assert.equal(t.error.code, ERR.INVALID_PARAMS);
  const m = await handleMessage({ jsonrpc: "2.0", id: 9, method: "nope/nope" }, opts);
  assert.equal(m.error.code, ERR.METHOD_NOT_FOUND);
  const inv = await handleMessage({ id: 10, method: "ping" }, opts);
  assert.equal(inv.error.code, ERR.INVALID_REQUEST);
});

test("long output is truncated with a hint", async () => {
  const r = await handleMessage({ jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "big" } }, opts);
  assert.ok(r.result.content[0].text.length < MAX_TEXT_CHARS + 200);
  assert.match(r.result.content[0].text, /truncated/);
});

test("batches return only request responses", async () => {
  const out = await handleBody(
    [
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { jsonrpc: "2.0", method: "notifications/initialized" },
    ],
    opts,
  );
  assert.equal(out.length, 1);
  assert.deepEqual(out[0], { jsonrpc: "2.0", id: 1, result: {} });
});

test("every tools/call is reported to onToolCall with its outcome, and a failing reporter changes nothing", async () => {
  const write = { ...echo, name: "write_echo", annotations: { readOnlyHint: false }, redact: ["n"] };
  const tools = [echo, boom, write];
  const ctx = { user: { id: 9 } };
  const seen = [];
  const onToolCall = async (c) => seen.push(c);
  const call = (id, name, args) => handleMessage({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }, { tools, ctx, onToolCall });

  await call(1, "echo", { n: 1 });
  await call(2, "write_echo", { n: 2 });
  await call(3, "boom", {});
  await call(4, "echo", { n: "x" });
  await call(5, "missing", {});

  assert.deepEqual(
    seen.map((c) => [c.name, c.outcome, c.isWrite]),
    [
      ["echo", "ok", false],
      ["write_echo", "ok", true],
      ["boom", "error", false],
      ["echo", "invalid", false],
      ["missing", "unknown_tool", false],
    ],
  );
  assert.deepEqual(seen[1].args, { n: 2 });
  assert.equal(seen[2].text, "Forbidden: nope");
  // the raw value and the tool's redaction rules travel with the report, for the activity log
  assert.deepEqual(seen[1].value, { n: 2, user: 9 });
  assert.equal(seen[2].value, undefined);
  assert.deepEqual(seen.map((c) => c.redact), [undefined, ["n"], undefined, undefined, undefined]);
  assert.ok(seen.every((c) => Number.isFinite(c.durationMs)));

  // A reporter that throws must not turn a good answer into an error.
  const res = await handleMessage(
    { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "echo", arguments: { n: 3 } } },
    { tools, ctx, onToolCall: async () => { throw new Error("db down"); } },
  );
  assert.equal(res.result.isError, false);
});

test("every advertised tool takes an optional reason, which is split off before the tool's strict schema", async () => {
  const listed = (await handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list" }, { tools: [echo], ctx: {} })).result.tools;
  const schema = listed[0].inputSchema;
  assert.equal(schema.properties.reason.type, "string");
  assert.equal(schema.properties.n.type, "integer");
  assert.ok(!(schema.required || []).includes("reason"));

  const seen = [];
  const res = await handleMessage(
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo", arguments: { n: 4, reason: "  كم بعنا اليوم؟  " } } },
    { tools: [echo], ctx: { user: { id: 1 } }, onToolCall: async (c) => seen.push(c) },
  );
  assert.equal(res.result.isError, false);
  assert.deepEqual(seen[0].args, { n: 4 });
  assert.equal(seen[0].reason, "كم بعنا اليوم؟");
});

test("splitReason: missing, blank or non-string reasons become null; long ones are cut", () => {
  const { splitReason, REASON_MAX_CHARS } = require("../lib/protocol");
  assert.deepEqual(splitReason({ n: 1 }), { args: { n: 1 }, reason: null });
  assert.deepEqual(splitReason({ n: 1, reason: "   " }), { args: { n: 1 }, reason: null });
  assert.deepEqual(splitReason({ n: 1, reason: 5 }), { args: { n: 1 }, reason: null });
  assert.deepEqual(splitReason(undefined), { args: undefined, reason: null });
  assert.equal(splitReason({ reason: "x".repeat(2000) }).reason.length, REASON_MAX_CHARS);
});
