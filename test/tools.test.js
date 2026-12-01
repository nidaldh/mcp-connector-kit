"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { z } = require("zod");
const { idempotencyConfig, callIdempotencyKey, usesIdempotencyKey } = require("../lib/tools");
const { defineTool, validateTools, clean, idempotencyKey, READ, CREATE, UPDATE } = require("../lib/tools");

const noop = async () => ({});

test("defineTool builds a strict schema and defaults to read-only annotations", () => {
  const t = defineTool({ name: "sales_summary", title: "Sales", description: "d", schema: { from: z.string().optional() }, handler: noop });
  assert.equal(t.inputSchema.safeParse({ from: "x" }).success, true);
  assert.equal(t.inputSchema.safeParse({ other: 1 }).success, false);
  assert.equal(t.annotations.readOnlyHint, true);
  assert.equal(t.annotations.title, "Sales");
});

test("write presets mark readOnlyHint false, so the activity log treats them as writes", () => {
  assert.equal(CREATE.readOnlyHint, false);
  assert.equal(UPDATE.readOnlyHint, false);
  assert.equal(UPDATE.destructiveHint, true);
  assert.equal(READ.readOnlyHint, true);
});

test("defineTool refuses a declared reason, a bad name, no handler or no description", () => {
  assert.throws(() => defineTool({ name: "x", description: "d", schema: { reason: z.string() }, handler: noop }), /reason/);
  assert.throws(() => defineTool({ name: "Bad-Name", description: "d", handler: noop }), /bad tool name/);
  assert.throws(() => defineTool({ name: "x", description: "d" }), /handler/);
  assert.throws(() => defineTool({ name: "x", handler: noop }), /description/);
});

test("validateTools refuses duplicates, empty lists and hand-made tools", () => {
  const a = defineTool({ name: "a", description: "d", handler: noop });
  assert.equal(validateTools([a]).length, 1);
  assert.throws(() => validateTools([a, a]), /duplicate/);
  assert.throws(() => validateTools([]), /non-empty/);
  assert.throws(() => validateTools([{ name: "x", handler: noop }]), /defineTool/);
});

test("clean drops empty values; idempotencyKey is stable per user and content", () => {
  assert.deepEqual(clean({ a: 1, b: undefined, c: null, d: "", e: 0 }), { a: 1, e: 0 });
  const k1 = idempotencyKey("mcp", 7, [10.5, "2026-11-30", undefined]);
  assert.equal(k1, idempotencyKey("mcp", 7, [10.5, "2026-11-30", null]));
  assert.notEqual(k1, idempotencyKey("mcp", 8, [10.5, "2026-11-30", null]));
  assert.match(k1, /^mcp:[0-9a-f]{48}$/);
});

test("idempotencyKey keeps returning the exact keys 0.2 returned", () => {
  // Taken from main at 0.2.1: a host's stored keys must keep matching after an upgrade.
  assert.equal(idempotencyKey("mcp", "5", [12.5, "note", undefined]), "mcp:f8334158eaa8e505d2d6a9281156763150cbd7a716158cb8");
});

test("idempotencyKey takes another separator; the hash does not change", () => {
  assert.equal(idempotencyKey("mcp", "5", [12.5, "note", undefined], { separator: "-" }), "mcp-f8334158eaa8e505d2d6a9281156763150cbd7a716158cb8");
  assert.throws(() => idempotencyKey("mcp", "5", [], { separator: " " }), /separator/);
});

test("idempotencyConfig: safe defaults, and a bad prefix, separator or header name is refused at startup", () => {
  assert.deepEqual(idempotencyConfig(), { header: "Idempotency-Key", prefix: "mcp", separator: "-" });
  assert.deepEqual(idempotencyConfig({ header: false, prefix: "app_1", separator: "_" }), { header: false, prefix: "app_1", separator: "_" });
  assert.equal(idempotencyConfig({ header: "X-Request-Key" }).header, "X-Request-Key");
  assert.throws(() => idempotencyConfig({ prefix: "a:b" }), /prefix/);
  assert.throws(() => idempotencyConfig({ prefix: "x".repeat(33) }), /prefix/);
  assert.throws(() => idempotencyConfig({ separator: "/" }), /separator/);
  assert.throws(() => idempotencyConfig({ header: "Bad Header" }), /header/);
  assert.throws(() => idempotencyConfig({ header: "Authorization" }), /header/);
});

test("the automatic key: letters, digits, - and _ only, stable per user, tool and arguments whatever the key order", () => {
  const cfg = idempotencyConfig();
  const k = callIdempotencyKey(cfg, { userId: 7, tool: "create_expense", args: { amount: 5, meta: { b: 1, a: [2, { y: 1, x: 2 }] } } });
  assert.match(k, /^mcp-[0-9a-f]{48}$/);
  assert.match(k, /^[A-Za-z0-9_-]+$/);
  assert.equal(k, callIdempotencyKey(cfg, { userId: "7", tool: "create_expense", args: { meta: { a: [2, { x: 2, y: 1 }], b: 1 }, amount: 5 } }));
  assert.notEqual(k, callIdempotencyKey(cfg, { userId: 8, tool: "create_expense", args: { amount: 5, meta: { b: 1, a: [2, { y: 1, x: 2 }] } } }));
  assert.notEqual(k, callIdempotencyKey(cfg, { userId: 7, tool: "create_other", args: { amount: 5, meta: { b: 1, a: [2, { y: 1, x: 2 }] } } }));
  assert.notEqual(k, callIdempotencyKey(cfg, { userId: 7, tool: "create_expense", args: { amount: 6, meta: { b: 1, a: [2, { y: 1, x: 2 }] } } }));
  // array order is content, not noise
  assert.notEqual(callIdempotencyKey(cfg, { userId: 7, tool: "t", args: { a: [1, 2] } }), callIdempotencyKey(cfg, { userId: 7, tool: "t", args: { a: [2, 1] } }));
  // the second write of one call gets its own key, and the same one on a retry
  const second = callIdempotencyKey(cfg, { userId: 7, tool: "t", args: {} }, 1);
  assert.notEqual(second, callIdempotencyKey(cfg, { userId: 7, tool: "t", args: {} }, 0));
  assert.equal(second, callIdempotencyKey(cfg, { userId: 7, tool: "t", args: {} }, 1));
  // the longest possible key
  assert.equal(callIdempotencyKey(idempotencyConfig({ prefix: "p".repeat(32) }), { userId: 1, tool: "t", args: {} }).length, 81);
});

test("which tools get a key: creates by default, never reads, updates only when they ask", () => {
  const mk = (extra) => defineTool({ name: "t", description: "d", handler: async () => 1, ...extra });
  assert.equal(usesIdempotencyKey(mk({})), false);
  assert.equal(usesIdempotencyKey(mk({ annotations: CREATE })), true);
  assert.equal(usesIdempotencyKey(mk({ annotations: UPDATE })), false, "A to B and back to A must not be replayed");
  assert.equal(usesIdempotencyKey(mk({ annotations: UPDATE, idempotency: true })), true);
  assert.equal(usesIdempotencyKey(mk({ annotations: CREATE, idempotency: false })), false);
  assert.throws(() => mk({ idempotency: "yes" }), /idempotency/);
});

test("defineTool keeps a tool's redaction rules and refuses malformed ones", () => {
  const t = defineTool({ name: "t", description: "d", handler: noop, redact: ["pin"] });
  assert.deepEqual(t.redact, ["pin"]);
  assert.equal("redact" in defineTool({ name: "t", description: "d", handler: noop }), false);
  assert.throws(() => defineTool({ name: "t", description: "d", handler: noop, redact: "pin" }), /redact/);
});
