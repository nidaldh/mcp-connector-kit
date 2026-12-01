"use strict";

// The activity log on a real MySQL/MariaDB: what a guarded router shows to
// whom, and what redaction actually leaves in the table.
//
//   MCP_KIT_TEST_DB_URL='mysql://user:pass@127.0.0.1:3306/?allowPublicKeyRetrieval=true' npm run test:db

const test = require("node:test");
const assert = require("node:assert/strict");
const { skip, startStack, oauthClient } = require("./helpers/stack");

test("the guarded activity router: an admin sees every row, a clerk only their own, a stranger nothing", { skip }, async () => {
  const stack = await startStack({ mountActivity: false });
  const { host, base, connector, rpc, stop } = stack;
  try {
    // Owner (id 1) is the admin; anyone else with a live session sees their own rows.
    host.hooks.authorizeActivityAccess = async (req) => {
      const h = req.headers.authorization || "";
      const v = h.startsWith("Bearer ") ? await host.hooks.verifyToken(h.slice(7)) : null;
      if (!v) return null;
      return v.user.id === "1" ? { scope: "all" } : { scope: "own", userId: v.user.id };
    };
    host.app.use("/admin/activity", connector.activityRouter);
    const claude = await oauthClient(stack);
    const owner = await claude.connect();
    const clerk = await claude.connect("Clerk", "clerk-pw");
    await rpc(owner.access_token, "tools/call", { name: "whoami", arguments: {} });
    await rpc(owner.access_token, "tools/call", { name: "add_note", arguments: { text: "owner note" } });
    await rpc(clerk.access_token, "tools/call", { name: "whoami", arguments: {} });

    const get = async (qs, token) => {
      const r = await fetch(`${base}/admin/activity${qs}`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
      return { status: r.status, body: await r.json() };
    };
    const users = (out) => [...new Set(out.body.rows.map((r) => r.user_id))].sort();

    const all = await get("?limit=50", owner.access_token);
    assert.equal(all.status, 200);
    assert.deepEqual(users(all), ["1", "2"]);
    assert.deepEqual(users(await get("?user_id=2", owner.access_token)), ["2"], "an admin may filter by user");

    for (const qs of ["?limit=50", "?user_id=1", "?user_id=1&event=tool_call", "?writes_only=1&user_id=1"]) {
      const mine = await get(qs, clerk.access_token);
      assert.equal(mine.status, 200, qs);
      assert.ok(mine.body.rows.every((r) => r.user_id === "2"), `${qs}: a clerk never sees another user's row`);
      assert.ok(!JSON.stringify(mine.body).includes("owner note"), qs);
    }
    assert.ok((await get("?limit=50", clerk.access_token)).body.rows.length >= 2, "and does see their own (a connect and a call)");

    for (const token of [null, "garbage"]) {
      const out = await get("?limit=50", token);
      assert.equal(out.status, 403);
      assert.deepEqual(out.body, { error: "Forbidden." });
    }

    // a session that ends loses access at once
    await connector.revokeUser("2");
    assert.equal((await get("", clerk.access_token)).status, 403);
  } finally {
    await stop();
  }
});

test("redaction is what reaches the table: arguments, a write's result, an error and the reason", { skip }, async () => {
  const stack = await startStack({ connectorOptions: { activity: { redact: ["text", "password"] } } });
  const { db, rpc, stop } = stack;
  try {
    const claude = await oauthClient(stack);
    const owner = await claude.connect();
    const clerk = await claude.connect("Clerk", "clerk-pw");
    await rpc(owner.access_token, "tools/call", { name: "add_note", arguments: { text: "secret-note-1", reason: "save secret-note-1 for me" } });
    await rpc(clerk.access_token, "tools/call", { name: "add_note", arguments: { text: "secret-note-2" } }); // refused: an error row
    await rpc(owner.access_token, "tools/call", { name: "add_note", arguments: { text: "secret-note-3", password: "hunter22" } }); // invalid: unknown argument
    await rpc(owner.access_token, "tools/call", { name: "no_such_tool", arguments: { password: "hunter23" } });

    const [rows] = await db.pool.query("SELECT outcome, arguments, reason, result_excerpt, error_message FROM mcp_activity_log WHERE event = 'tool_call' ORDER BY id");
    const args = (r) => (typeof r.arguments === "string" ? JSON.parse(r.arguments) : r.arguments);
    assert.deepEqual(rows.map((r) => r.outcome), ["ok", "error", "invalid", "unknown_tool"]);
    assert.deepEqual(args(rows[0]), { text: "[REDACTED]" });
    assert.equal(rows[0].reason, "save [REDACTED] for me");
    assert.equal(rows[0].result_excerpt, '{\n "id": 1\n}', "a result with nothing to hide is stored as before");
    assert.deepEqual(args(rows[1]), { text: "[REDACTED]" });
    assert.match(rows[1].error_message, /Forbidden/);
    assert.deepEqual(args(rows[2]), { text: "[REDACTED]", password: "[REDACTED]" });
    assert.deepEqual(args(rows[3]), { password: "[REDACTED]" });
    const [[{ dump }]] = await db.pool.query("SELECT GROUP_CONCAT(CONCAT_WS('|', arguments, reason, result_excerpt, error_message) SEPARATOR '\\n') AS dump FROM mcp_activity_log");
    assert.ok(!/secret-note|hunter2/.test(dump), "no raw value anywhere in the table");
  } finally {
    await stop();
  }
});
