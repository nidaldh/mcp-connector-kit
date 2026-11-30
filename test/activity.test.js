"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const a = require("../lib/activity");

const who = { userId: 7, sessionId: "s-1", userAgent: "MCP: Claude", ip: "1.2.3.4" };

test("a write tool call keeps the user, client, arguments and the result", () => {
  const row = a.buildToolCallEntry(
    { name: "update_product_price", isWrite: true, args: { id: 5, price: 9.5 }, reason: "غيّر سعر الخيمة لـ 9.5", outcome: "ok", text: '{"ok":true}', durationMs: 12.6 },
    who,
  );
  assert.equal(row.event, "tool_call");
  assert.equal(row.user_id, 7);
  assert.equal(row.session_id, "s-1");
  assert.equal(row.client_name, "Claude");
  assert.equal(row.is_write, 1);
  assert.equal(row.outcome, "ok");
  assert.deepEqual(JSON.parse(row.arguments), { id: 5, price: 9.5 });
  assert.equal(row.result_excerpt, '{"ok":true}');
  assert.equal(row.reason, "غيّر سعر الخيمة لـ 9.5");
  assert.equal(row.error_message, null);
  assert.equal(row.duration_ms, 13);
  assert.equal(row.ip, "1.2.3.4");
});

test("a read keeps no result text; a failure keeps the error, not a result", () => {
  const read = a.buildToolCallEntry({ name: "sales_summary", isWrite: false, args: {}, outcome: "ok", text: "x".repeat(50_000) }, who);
  assert.equal(read.is_write, 0);
  assert.equal(read.result_excerpt, null);

  const denied = a.buildToolCallEntry(
    { name: "create_expense", isWrite: true, args: { amount: 1 }, outcome: "error", text: "Forbidden: nope" },
    who,
  );
  assert.equal(denied.result_excerpt, null);
  assert.equal(denied.error_message, "Forbidden: nope");
});

test("columns are bounded and arguments stay valid JSON when cut", () => {
  const row = a.buildToolCallEntry(
    { name: "create_expense", isWrite: true, args: { note: "ن".repeat(10_000) }, outcome: "error", text: "e".repeat(5000) },
    { ...who, userAgent: `MCP: ${"c".repeat(500)}` },
  );
  const args = JSON.parse(row.arguments);
  assert.equal(args._truncated, true);
  assert.ok(row.arguments.length < a.MAX_ARGS_CHARS + 100);
  assert.ok(row.error_message.length <= a.MAX_ERROR_CHARS);
  assert.ok(row.client_name.length <= 200);
  assert.equal(a.serializeArgs(undefined), null);
});

test("a connect row records the redirect host only, never the full redirect URI", () => {
  const row = a.buildConnectEntry({
    userId: 3,
    clientId: "mcp_x",
    clientName: "ChatGPT",
    redirectUri: "https://chatgpt.com/connector_platform_oauth_redirect?x=1",
    ip: "5.6.7.8",
  });
  assert.equal(row.event, "connect");
  assert.equal(row.outcome, "ok");
  assert.deepEqual(JSON.parse(row.arguments), { redirect_host: "chatgpt.com" });
  assert.equal(row.client_id, "mcp_x");
  assert.equal(row.reason, null);
});

test("isWriteTool trusts readOnlyHint: false only", () => {
  assert.equal(a.isWriteTool({ annotations: { readOnlyHint: false } }), true);
  assert.equal(a.isWriteTool({ annotations: { readOnlyHint: true } }), false);
  assert.equal(a.isWriteTool({ annotations: {} }), false);
  assert.equal(a.isWriteTool(undefined), false);
});

test("listing filters drop anything malformed and cap the limit", () => {
  assert.deepEqual(a.parseListFilters({}), { limit: 50 });
  const f = a.parseListFilters({
    limit: "9999",
    before_id: "120",
    user_id: "4",
    tool: "update_product_price",
    event: "tool_call",
    outcome: "error",
    writes_only: "1",
    from: "2026-11-01",
    to: "2026-11-30",
  });
  assert.deepEqual(f, {
    limit: 200,
    beforeId: 120,
    userId: "4",
    tool: "update_product_price",
    event: "tool_call",
    outcome: "error",
    writesOnly: true,
    from: "2026-11-01",
    to: "2026-11-30",
  });
  const bad = a.parseListFilters({ limit: "0", user_id: "1 OR 1=1", tool: "x'; DROP", event: "nope", from: "2026-1-1", writes_only: "yes" });
  assert.deepEqual(bad, { limit: 1 });
});

test("the WHERE clause is parameterised and covers whole days", () => {
  const { sql, params } = a.buildListWhere(a.parseListFilters({ user_id: "4", writes_only: "1", from: "2026-11-01", to: "2026-11-30" }));
  assert.equal(sql, "WHERE l.user_id = ? AND l.is_write = 1 AND l.created_at >= ? AND l.created_at < DATE_ADD(?, INTERVAL 1 DAY)");
  assert.deepEqual(params, ["4", "2026-11-01 00:00:00", "2026-11-30"]);
  assert.deepEqual(a.buildListWhere({ limit: 50 }), { sql: "", params: [] });
});
