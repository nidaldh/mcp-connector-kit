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

// ---- redaction -------------------------------------------------------------

const red = (input) => ({ ...a.redactionConfig(input), logger: { error() {} } });
const writeCall = (extra) => ({ name: "create_card", isWrite: true, outcome: "ok", durationMs: 1, ...extra });

test("without redaction rules a row is exactly what 0.2 wrote", () => {
  const call = writeCall({ args: { password: "hunter22" }, reason: "r", text: '{\n "password": "hunter22"\n}', value: { password: "hunter22" } });
  assert.deepEqual(a.buildToolCallEntry(call, who, red(undefined)), a.buildToolCallEntry(call, who));
  assert.match(a.buildToolCallEntry(call, who).arguments, /hunter22/);
});

test("a bare name is redacted at any depth, in any letter case; the key stays and shows the marker", () => {
  const row = a.buildToolCallEntry(
    writeCall({ args: { user: "sara", Password: "hunter22", nested: { list: [{ password: "p-two-2", keep: 1 }] }, pin: 1234 }, text: "{}", value: {} }),
    who,
    red(["password", "pin"]),
  );
  assert.deepEqual(JSON.parse(row.arguments), {
    user: "sara",
    Password: a.REDACTED,
    nested: { list: [{ password: a.REDACTED, keep: 1 }] },
    pin: a.REDACTED,
  });
  assert.equal(a.REDACTED, "[REDACTED]");
});

test("a dotted path is matched from the root, * is any one key, arrays are transparent", () => {
  const args = { card: { number: "4111111111111111", holder: "Sara" }, number: 5, items: [{ card: { number: "x-9999" } }], by: { a: { secret: "s-aaaa" }, b: { secret: "s-bbbb" } } };
  const row = a.buildToolCallEntry(writeCall({ args, text: "{}", value: {} }), who, red(["card.number", "by.*.secret"]));
  assert.deepEqual(JSON.parse(row.arguments), {
    card: { number: a.REDACTED, holder: "Sara" },
    number: 5,
    items: [{ card: { number: "x-9999" } }],
    by: { a: { secret: a.REDACTED }, b: { secret: a.REDACTED } },
  });
});

test("a whole object under a redacted key is replaced, not walked", () => {
  const row = a.buildToolCallEntry(writeCall({ args: { card: { number: "4111111111111111", cvv: "123" } }, text: "{}", value: {} }), who, red(["card"]));
  assert.deepEqual(JSON.parse(row.arguments), { card: a.REDACTED });
});

test("the stored result is redacted by field, and a redacted input value is scrubbed from the result, the error and the reason", () => {
  const ok = a.buildToolCallEntry(
    writeCall({
      args: { password: "hunter22", note: "n" },
      reason: "set my password to hunter22 please",
      value: { id: 9, echoed: "saved hunter22", session: { token: "tok-abcdef" } },
      text: "ignored when rules exist",
    }),
    who,
    red(["password", "token"]),
  );
  assert.deepEqual(JSON.parse(ok.result_excerpt), { id: 9, echoed: `saved ${a.REDACTED}`, session: { token: a.REDACTED } });
  assert.equal(ok.reason, `set my password to ${a.REDACTED} please`);

  const failed = a.buildToolCallEntry(
    { name: "create_card", isWrite: true, outcome: "error", args: { password: "hunter22" }, text: 'Conflict (409): {"password":"hunter22","why":"weak"}', durationMs: 1 },
    who,
    red(["password"]),
  );
  assert.equal(failed.error_message, `Conflict (409): {"password":"${a.REDACTED}","why":"weak"}`);
  assert.ok(!JSON.stringify(failed).includes("hunter22"));
});

test("a text result is scrubbed too, and values under 4 characters are left alone in text", () => {
  const row = a.buildToolCallEntry(writeCall({ args: { pin: "12", password: "hunter22" }, value: "created 12 items for hunter22", text: "created 12 items for hunter22" }), who, red(["pin", "password"]));
  assert.equal(row.result_excerpt, `created 12 items for ${a.REDACTED}`);
  assert.deepEqual(JSON.parse(row.arguments), { pin: a.REDACTED, password: a.REDACTED });
});

test("redaction runs before the size cap, so a cut preview never carries the raw value", () => {
  const row = a.buildToolCallEntry(writeCall({ args: { password: "hunter22", filler: "x".repeat(a.MAX_ARGS_CHARS) }, text: "{}", value: {} }), who, red(["password"]));
  const stored = JSON.parse(row.arguments);
  assert.equal(stored._truncated, true);
  assert.ok(!row.arguments.includes("hunter22"));
  assert.ok(stored.preview.includes(a.REDACTED));
});

test("global rules cover a call with bad arguments and a call to an unknown tool", () => {
  for (const outcome of ["invalid", "unknown_tool"]) {
    const row = a.buildToolCallEntry({ name: "x", isWrite: false, outcome, args: { password: "hunter22", extra: [{ password: "hunter23" }] }, text: "Invalid arguments: hunter22", durationMs: 1 }, who, red(["password"]));
    assert.ok(!JSON.stringify(row).includes("hunter2"), outcome);
    assert.equal(row.error_message, `Invalid arguments: ${a.REDACTED}`);
  }
});

test("a tool's own rules add to the global ones, or replace them", () => {
  const args = { password: "hunter22", pin: "9876", token: "page-2-cursor" };
  const added = a.buildToolCallEntry(writeCall({ args, redact: ["pin"], text: "{}", value: {} }), who, red(["password", "token"]));
  assert.deepEqual(JSON.parse(added.arguments), { password: a.REDACTED, pin: a.REDACTED, token: a.REDACTED });
  const replaced = a.buildToolCallEntry(writeCall({ args, redact: { fields: ["pin"], replaceGlobal: true }, text: "{}", value: {} }), who, red(["password", "token"]));
  assert.deepEqual(JSON.parse(replaced.arguments), { password: "hunter22", pin: a.REDACTED, token: "page-2-cursor" });
  const toolOnly = a.buildToolCallEntry(writeCall({ args, redact: ["pin"], text: "{}", value: {} }), who, red(undefined));
  assert.deepEqual(JSON.parse(toolOnly.arguments), { password: "hunter22", pin: a.REDACTED, token: "page-2-cursor" });
});

test("a custom function runs last, on the already redacted row, and may change any of the four fields", () => {
  const seen = [];
  const custom = (e) => {
    seen.push(e);
    return { arguments: { ...e.arguments, phone: "***" }, result: e.result.replace(/\d{10}/g, "##########"), reason: null };
  };
  const row = a.buildToolCallEntry(
    writeCall({ args: { password: "hunter22", phone: "0791234567" }, reason: "call 0791234567", value: "sent to 0791234567", text: "sent to 0791234567" }),
    who,
    red({ fields: ["password"], custom }),
  );
  assert.deepEqual(seen[0].arguments, { password: a.REDACTED, phone: "0791234567" });
  assert.deepEqual([seen[0].tool, seen[0].outcome, seen[0].isWrite, seen[0].error], ["create_card", "ok", true, null]);
  assert.deepEqual(JSON.parse(row.arguments), { password: a.REDACTED, phone: "***" });
  assert.equal(row.result_excerpt, "sent to ##########");
  assert.equal(row.reason, null);
});

test("a custom function that throws, returns junk or a promise fails closed: markers, never the raw row, never a dropped row", () => {
  const errors = [];
  const call = writeCall({ args: { phone: "0791234567" }, reason: "call 0791234567", value: "sent to 0791234567", text: "sent to 0791234567" });
  const bad = [() => { throw new Error("boom"); }, () => "nope", async (e) => e, () => ({ result: 5 }), () => ({ reason: {} })];
  for (const custom of bad) {
    const row = a.buildToolCallEntry(call, who, { ...a.redactionConfig({ custom }), logger: { error: (...m) => errors.push(m.join(" ")) } });
    assert.deepEqual(JSON.parse(row.arguments), { _redaction_failed: true });
    assert.equal(row.reason, a.REDACTED);
    assert.equal(row.result_excerpt, a.REDACTED);
    assert.equal(row.error_message, null);
    assert.equal(row.tool, "create_card");
    assert.ok(!JSON.stringify(row).includes("0791234567"));
  }
  assert.equal(errors.length, bad.length);
  assert.ok(errors.every((e) => !e.includes("0791234567")));
});

test("redaction rules are checked at startup", () => {
  assert.deepEqual(a.redactionConfig(undefined).rules, []);
  assert.throws(() => a.redactionConfig("password"), /redact/);
  assert.throws(() => a.redactionConfig([""]), /redact/);
  assert.throws(() => a.redactionConfig(["a..b"]), /redact/);
  assert.throws(() => a.redactionConfig([5]), /redact/);
  assert.throws(() => a.redactionConfig({ fields: ["a"], custom: "x" }), /custom/);
  assert.throws(() => a.toolRedaction({ fields: "pin" }), /redact/);
  assert.throws(() => a.toolRedaction(() => {}), /redact/);
});

test("a key named __proto__ is kept in the row like any other, and can be redacted", () => {
  const args = JSON.parse('{"__proto__": {"password": "hunter22"}, "a": 1}');
  const row = a.buildToolCallEntry(writeCall({ args, text: "{}", value: {} }), who, red(["password"]));
  assert.equal(row.arguments, '{"__proto__":{"password":"[REDACTED]"},"a":1}');
});

// ---- upload links ------------------------------------------------------------

const TICKET = "mcpu1." + "Ab3_-".repeat(40);
const linkCall = (extra = {}) => ({
  name: "attach_receipt",
  isWrite: true,
  args: { expense_id: 5, note: `resend ${TICKET}`, nested: [{ link: TICKET }] },
  reason: `the user opened https://h/mcp-upload/#${TICKET} twice`,
  outcome: "ok",
  text: JSON.stringify({ upload_page: `https://h/mcp-upload/#${TICKET}`, direct: { ticket: TICKET } }),
  ...extra,
});

test("with uploads on, a ticket is removed from every stored field of a row, with or without redaction rules", () => {
  for (const redaction of [{ scrubTickets: true }, { ...red(["password"]), scrubTickets: true }]) {
    const row = a.buildToolCallEntry(linkCall(), who, redaction);
    for (const field of ["arguments", "reason", "result_excerpt"]) {
      assert.ok(!row[field].includes("mcpu1."), field);
      assert.ok(row[field].includes("[REDACTED]"), field);
    }
    assert.equal(JSON.parse(row.arguments).expense_id, 5);
    assert.equal(JSON.parse(row.result_excerpt).upload_page, "https://h/mcp-upload/#[REDACTED]");
  }
  const failed = a.buildToolCallEntry(linkCall({ outcome: "error", text: `Error: bad ${TICKET}` }), who, { scrubTickets: true });
  assert.equal(failed.error_message, "Error: bad [REDACTED]");
});

test("without uploads a row is untouched, ticket-shaped text included", () => {
  for (const redaction of [undefined, {}, red(undefined)]) {
    const row = a.buildToolCallEntry(linkCall(), who, redaction);
    assert.ok(row.result_excerpt.includes(TICKET));
    assert.ok(row.reason.includes(TICKET.slice(0, 50)));
    assert.deepEqual(JSON.parse(row.arguments), linkCall().args);
  }
});

test("the ticket scrub runs before the size cap: no fragment of a ticket survives a cut", () => {
  const text = "x".repeat(a.MAX_RESULT_CHARS - 30) + TICKET + " tail";
  const row = a.buildToolCallEntry(linkCall({ text, args: { pad: "y".repeat(a.MAX_ARGS_CHARS - 40), t: TICKET } }), who, { scrubTickets: true });
  assert.ok(!row.result_excerpt.includes("mcpu1"));
  assert.ok(!row.arguments.includes("mcpu1"));
});

test("scrubTickets walks values and leaves everything else as it was", () => {
  assert.equal(a.scrubTickets(`a ${TICKET} b ${TICKET}`), "a [REDACTED] b [REDACTED]");
  assert.deepEqual(a.scrubTickets({ a: [TICKET, 5, null, { b: TICKET }], c: true }), { a: ["[REDACTED]", 5, null, { b: "[REDACTED]" }], c: true });
  assert.equal(a.scrubTickets("mcpu1.short"), "mcpu1.short");
  assert.equal(a.scrubTickets(null), null);
  assert.equal(a.scrubTickets(7), 7);
});

test("upload rows can be filtered", () => {
  assert.equal(a.EVENTS.UPLOAD, "upload");
  assert.equal(a.parseListFilters({ event: "upload" }).event, "upload");
});

test("an upload row says who sent what where, and never the file or its name", () => {
  const base = { userId: 7, linkId: "ab".repeat(16), method: "POST", path: "/api/expenses/5/receipt", mime: "image/png", bytes: 1234, label: "Receipt", ip: "9.9.9.9", durationMs: 41.4 };
  const ok = a.buildUploadEntry({ ...base, outcome: "ok" });
  assert.deepEqual(
    { ...ok, arguments: JSON.parse(ok.arguments) },
    {
      event: "upload",
      user_id: 7,
      session_id: null,
      client_id: null,
      client_name: null,
      tool: null,
      is_write: 1,
      outcome: "ok",
      arguments: { link_id: "ab".repeat(16), method: "POST", path: "/api/expenses/5/receipt", mime: "image/png", bytes: 1234, label: "Receipt" },
      reason: null,
      result_excerpt: null,
      error_message: null,
      duration_ms: 41,
      ip: "9.9.9.9",
    },
  );
  const failed = a.buildUploadEntry({ ...base, mime: undefined, label: null, outcome: "error", code: "forbidden", status: 403, detail: `no ${TICKET} for you` });
  assert.equal(failed.outcome, "error");
  assert.equal(failed.error_message, "forbidden: 403: no [REDACTED] for you");
  assert.deepEqual(Object.keys(JSON.parse(failed.arguments)), ["link_id", "method", "path", "bytes"]);
  const early = a.buildUploadEntry({ ...base, outcome: "error", code: "too_large", detail: "x".repeat(5000) });
  assert.ok(early.error_message.length <= a.MAX_ERROR_CHARS + 1);
  assert.ok(early.error_message.startsWith("too_large: xxx"));
});

test("a ticket is removed wherever the model put it: an object key, or deeper than the walk goes", () => {
  let deep = { t: TICKET };
  for (let i = 0; i < 55; i++) deep = { d: deep };
  const row = a.buildToolCallEntry(linkCall({ args: { [TICKET]: 1, list: [{ [`x ${TICKET}`]: TICKET }], deep } }), who, { scrubTickets: true });
  assert.ok(!row.arguments.includes("mcpu1"), row.arguments.slice(0, 120));
  assert.deepEqual(Object.keys(JSON.parse(row.arguments)).sort(), ["[REDACTED]", "deep", "list"]);
  assert.deepEqual(a.scrubTickets({ [TICKET]: { [TICKET]: 2 } }), { "[REDACTED]": { "[REDACTED]": 2 } });
});
