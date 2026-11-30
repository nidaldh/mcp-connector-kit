"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { z } = require("zod");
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
