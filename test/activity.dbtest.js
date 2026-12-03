"use strict";

// The activity log on a real MySQL/MariaDB: what a guarded router shows to
// whom, and what redaction actually leaves in the table.
//
//   MCP_KIT_TEST_DB_URL='mysql://user:pass@127.0.0.1:3306/?allowPublicKeyRetrieval=true' npm run test:db

const test = require("node:test");
const assert = require("node:assert/strict");
const { skip, startStack, oauthClient } = require("./helpers/stack");

test("the guarded activity router: an admin sees every row, a clerk only their own, a stranger nothing", { skip }, async () => {
  const stack = await startStack();
  const { base, connector, rpc, stop } = stack;
  try {
    // The fake host's authorizeActivityAccess: the Owner (id 1) is the admin, anyone else sees their own rows.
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

test("upload links: the ticket never reaches the table, and each upload is a row of its own", { skip }, async () => {
  const stack = await startStack({ connectorOptions: { uploads: { secret: "u".repeat(32) } } });
  const { base, host, rpc, stop } = stack;
  try {
    const claude = await oauthClient(stack);
    const owner = await claude.connect();
    const clerk = await claude.connect("Clerk", "clerk-pw");
    const call = async (token, args, reason) => (await (await rpc(token, "tools/call", { name: "attach_photo", arguments: { ...args, ...(reason ? { reason } : {}) } })).json()).result;

    const out = await call(owner.access_token, { note_id: 3 });
    assert.equal(out.isError, false);
    const link = JSON.parse(out.content[0].text);
    assert.ok(link.url.startsWith(`${base}/mcp-upload/#mcpu1.`));
    // The model repeats the link in the reason of its next call.
    await call(owner.access_token, { note_id: 4 }, `the user says ${link.url} did not open`);

    const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from("pixels")]);
    const send = (l, body) => fetch(l.direct.url, { method: "POST", body, headers: { [l.direct.ticketHeader]: l.direct.ticket, "X-MCP-Upload-Filename": "me.png" } });
    const up = await send(link, png);
    assert.equal(up.status, 200);
    assert.deepEqual(await up.json(), { ok: true });
    assert.equal(host.photos.length, 1);
    assert.deepEqual({ ...host.photos[0], type: null, idem: null }, { by: "1", noteId: "3", type: null, bytes: host.photos[0].bytes, idem: null });
    assert.match(host.photos[0].type, /^multipart\/form-data/);
    assert.match(host.photos[0].idem, /^mcp-[0-9a-f]{48}$/);
    assert.ok(host.photos[0].bytes > png.length, "the image inside a multipart body");

    // The host's own guard decides: the clerk may mint a link, the route refuses the upload.
    const clerkLink = JSON.parse((await call(clerk.access_token, { note_id: 3 })).content[0].text);
    const refused = await send(clerkLink, png);
    assert.equal(refused.status, 403);
    assert.deepEqual(await refused.json(), { error: "forbidden" });
    assert.equal(host.photos.length, 1);

    const get = async (qs, token) => (await (await fetch(`${base}/admin/activity${qs}`, { headers: { authorization: `Bearer ${token}` } })).json()).rows;
    const everything = await get("?limit=50", owner.access_token);
    const dump = JSON.stringify(everything);
    assert.ok(!dump.includes("mcpu1."), "no ticket in any stored row");
    assert.ok(!dump.includes(owner.access_token));
    const minted = everything.find((r) => r.tool === "attach_photo" && r.user_id === "1" && r.arguments.note_id === 3);
    assert.equal(JSON.parse(minted.result_excerpt).url, `${base}/mcp-upload/#[REDACTED]`);
    assert.equal(JSON.parse(minted.result_excerpt).id, link.id, "the link id stays, to tie the upload to this call");
    assert.ok(everything.some((r) => r.reason && r.reason.includes("[REDACTED] did not open")));

    const uploads = await get("?event=upload", owner.access_token);
    assert.deepEqual(uploads.map((r) => [r.event, r.user_id, r.outcome]), [["upload", "2", "error"], ["upload", "1", "ok"]]);
    const [failed, ok] = uploads;
    assert.deepEqual(ok.arguments, { link_id: link.id, method: "POST", path: "/api/notes/3/photo", mime: "image/png", bytes: png.length, label: "Photo of note 3" });
    assert.equal(ok.user_name, "Owner");
    assert.equal(ok.tool, null);
    assert.equal(ok.error_message, null);
    assert.equal(failed.error_message, "forbidden: 403: owner only");
    assert.ok(!JSON.stringify(uploads).includes("me.png"), "the client's file name is not stored");

    const mine = await get("?event=upload", clerk.access_token);
    assert.deepEqual(mine.map((r) => r.user_id), ["2"], "a clerk sees only their own upload rows");
  } finally {
    await stop();
  }
});
