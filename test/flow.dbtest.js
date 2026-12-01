"use strict";

// The whole connector against a real MySQL/MariaDB: registration, login,
// code exchange, the single-use and PKCE rules, tools over loopback, the
// activity log, refresh rotation, a deactivated user, revocation and purge.
// These are the rules that live in SQL and routes, which unit tests cannot
// reach.
//
//   MCP_KIT_TEST_DB_URL='mysql://user:pass@127.0.0.1:3306/?allowPublicKeyRetrieval=true' npm run test:db
//
// allowPublicKeyRetrieval: MySQL 8.4+ (caching_sha2_password) over plain TCP.
//
// A throwaway database `mcpkit_test_<pid>_<ms>` is created and dropped.
// The host side (users, sessions) is faked in memory through the six hooks.

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");
const { z } = require("zod");
const { createConnector, defineTool, CREATE } = require("..");

const URL_ENV = process.env.MCP_KIT_TEST_DB_URL;
const skip = URL_ENV ? false : "set MCP_KIT_TEST_DB_URL to run";

const quiet = { log() {}, error() {} };

function challengeFor(verifier) {
  return crypto.createHash("sha256").update(verifier).digest("base64url");
}

async function setupDb() {
  const mysql = require("mysql2/promise");
  const name = `mcpkit_test_${process.pid}_${Date.now()}`;
  const admin = await mysql.createConnection(URL_ENV);
  await admin.query(`CREATE DATABASE \`${name}\` CHARACTER SET utf8mb4`);
  await admin.end();
  const u = new URL(URL_ENV);
  u.pathname = `/${name}`;
  const pool = mysql.createPool({ uri: u.toString(), multipleStatements: true, connectionLimit: 5 });
  for (const f of fs.readdirSync(path.join(__dirname, "..", "sql")).sort()) {
    await pool.query(fs.readFileSync(path.join(__dirname, "..", "sql", f), "utf8"));
  }
  return {
    pool,
    async drop() {
      await pool.query(`DROP DATABASE \`${name}\``);
      await pool.end();
    },
  };
}

/** A pretend host: users, server-side sessions, a bearer-guarded API. */
function fakeHost() {
  const users = new Map([
    ["1", { id: "1", name: "Owner", password: "right-pw", active: true }],
    ["2", { id: "2", name: "Clerk", password: "clerk-pw", active: true }],
  ]);
  const sessions = new Map(); // id -> { token, userId, label }
  const notes = [];

  function bySessionToken(token) {
    for (const [id, s] of sessions) if (s.token === token) return { id, ...s };
    return null;
  }

  const hooks = {
    async createSession(userId, { label }) {
      const id = crypto.randomUUID();
      const token = crypto.randomBytes(24).toString("base64url");
      sessions.set(id, { token, userId: String(userId), label });
      return { sessionId: id, token };
    },
    async verifyToken(token) {
      const s = bySessionToken(token);
      const u = s && users.get(s.userId);
      if (!u || !u.active) return null;
      return { user: { id: u.id, name: u.name }, sessionId: s.id, userAgent: s.label };
    },
    async deleteSession(id) {
      sessions.delete(String(id));
    },
    async isUserActive(userId) {
      const u = users.get(String(userId));
      return Boolean(u && u.active);
    },
    async findSessionIdByToken(token) {
      const s = bySessionToken(token);
      return s ? s.id : null;
    },
    async checkLogin({ fields }) {
      const u = [...users.values()].find((x) => x.name === fields.identifier);
      if (!u || !u.active || u.password !== fields.password) return { error: "Wrong name or password." };
      return { userId: u.id };
    },
  };

  const app = express();
  app.set("trust proxy", "loopback");
  const guard = async (req, res, next) => {
    const h = req.headers.authorization || "";
    const v = h.startsWith("Bearer ") ? await hooks.verifyToken(h.slice(7)) : null;
    if (!v) return res.status(401).json({ error: "no session" });
    req.user = v.user;
    next();
  };
  app.get("/api/me", guard, (req, res) => res.json(req.user));
  app.post("/api/notes", guard, express.json(), (req, res) => {
    if (req.user.id !== "1") return res.status(403).json({ error: "owner only" });
    notes.push({ by: req.user.id, text: req.body.text });
    res.status(201).json({ id: notes.length });
  });

  const tools = [
    defineTool({ name: "whoami", description: "The signed-in user.", handler: async (_a, { api }) => api("GET", "/api/me") }),
    defineTool({
      name: "add_note",
      description: "WRITES a note. Confirm with the user first.",
      schema: { text: z.string().min(1).max(200) },
      annotations: CREATE,
      handler: async (a, { api }) => api("POST", "/api/notes", { body: { text: a.text } }),
    }),
  ];
  return { app, hooks, users, sessions, notes, tools };
}

/** A throwaway database, the fake host on a random port, and the connector mounted on it. */
async function startStack() {
  const db = await setupDb();
  const host = fakeHost();
  const server = await new Promise((resolve) => {
    const s = host.app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const connector = createConnector({
    db: db.pool,
    hooks: host.hooks,
    tools: host.tools,
    server: { name: "demo", title: "Demo", instructions: "A demo." },
    api: { base },
    activity: { resolveUserName: async (id) => host.users.get(String(id))?.name },
    logger: quiet,
  });
  host.app.use(connector.oauthRouter);
  host.app.use("/mcp", connector.mcpRouter);
  host.app.use("/admin/activity", connector.activityRouter);

  const form = (body) => ({ method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(body).toString() });
  const rpc = (token, method, params, id = 1) =>
    fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id, method, params }) });

  async function stop() {
    await new Promise((resolve) => server.close(resolve));
    await db.drop();
  }
  return { db, host, base, connector, form, rpc, stop };
}

test("full connector flow", { skip }, async (t) => {
  const { db, host, base, connector, form, rpc, stop } = await startStack();

  try {
    // ---- register
    const reg = await fetch(`${base}/oauth/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"], client_name: "Claude" }) });
    assert.equal(reg.status, 201);
    const client = await reg.json();
    assert.match(client.client_id, /^mcp_/);
    const badReg = await fetch(`${base}/oauth/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["http://evil.example/cb"] }) });
    assert.equal(badReg.status, 400);

    const verifier = crypto.randomBytes(48).toString("base64url");
    const authParams = {
      client_id: client.client_id,
      redirect_uri: "https://claude.ai/api/mcp/auth_callback",
      response_type: "code",
      state: "st-1",
      code_challenge: challengeFor(verifier),
      code_challenge_method: "S256",
    };

    // ---- login page
    const pageRes = await fetch(`${base}/oauth/authorize?${new URLSearchParams(authParams)}`);
    assert.equal(pageRes.status, 200);
    assert.equal(pageRes.headers.get("x-frame-options"), "DENY");
    assert.match(await pageRes.text(), /claude\.ai/);

    // wrong redirect_uri: error page, never a redirect
    const wrongRedirect = await fetch(`${base}/oauth/authorize?${new URLSearchParams({ ...authParams, redirect_uri: "https://evil.example/cb" })}`, { redirect: "manual" });
    assert.equal(wrongRedirect.status, 400);

    // plain PKCE: redirected back with an error
    const plain = await fetch(`${base}/oauth/authorize?${new URLSearchParams({ ...authParams, code_challenge_method: "plain" })}`, { redirect: "manual" });
    assert.equal(plain.status, 302);
    assert.equal(new URL(plain.headers.get("location")).searchParams.get("error"), "invalid_request");

    // wrong password: the page again, with the error and the name kept, never the password
    const wrong = await fetch(`${base}/oauth/authorize`, form({ ...authParams, identifier: "Owner", password: "nope", action: "password" }));
    assert.equal(wrong.status, 200);
    const wrongHtml = await wrong.text();
    assert.match(wrongHtml, /Wrong name or password/);
    assert.match(wrongHtml, /value="Owner"/);
    assert.ok(!wrongHtml.includes("nope"));

    async function login(name, pw, params = authParams) {
      const ok = await fetch(`${base}/oauth/authorize`, form({ ...params, identifier: name, password: pw, action: "password" }));
      assert.equal(ok.status, 302);
      const loc = new URL(ok.headers.get("location"));
      assert.equal(loc.origin + loc.pathname, "https://claude.ai/api/mcp/auth_callback");
      assert.equal(loc.searchParams.get("state"), "st-1");
      assert.equal(loc.searchParams.get("iss"), base);
      return loc.searchParams.get("code");
    }
    const exchange = (code, v = verifier, extra = {}) =>
      fetch(`${base}/oauth/token`, form({ grant_type: "authorization_code", code, code_verifier: v, client_id: client.client_id, redirect_uri: authParams.redirect_uri, ...extra }));

    // ---- code exchange rules
    const code1 = await login("Owner", "right-pw");
    const badVerifier = await exchange(code1, crypto.randomBytes(48).toString("base64url"));
    assert.equal(badVerifier.status, 400);
    assert.equal((await badVerifier.json()).error, "invalid_grant");
    // a code that failed PKCE is burnt
    assert.equal((await exchange(code1)).status, 400);

    // two concurrent redemptions of one code: exactly one wins
    const code2 = await login("Owner", "right-pw");
    const both = await Promise.all([exchange(code2), exchange(code2)]);
    assert.deepEqual(both.map((r) => r.status).sort(), [200, 400]);
    const tokens = await both.find((r) => r.status === 200).json();
    assert.equal(both.find((r) => r.status === 200).headers.get("cache-control"), "no-store");
    assert.equal(tokens.token_type, "Bearer");
    assert.ok(tokens.access_token && tokens.refresh_token);
    assert.equal(host.sessions.size, 1);
    assert.equal([...host.sessions.values()][0].label, "MCP: Claude");

    // another client cannot redeem it
    const other = await (await fetch(`${base}/oauth/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }) })).json();
    const code3 = await login("Owner", "right-pw");
    assert.equal((await exchange(code3, verifier, { client_id: other.client_id })).status, 400);

    // ---- MCP over loopback
    const init = await (await rpc(tokens.access_token, "initialize", { protocolVersion: "2025-06-18" })).json();
    assert.equal(init.result.serverInfo.name, "demo");
    assert.match(init.result.instructions, /A demo\. .*reason/);
    const list = await (await rpc(tokens.access_token, "tools/list")).json();
    assert.deepEqual(list.result.tools.map((x) => x.name), ["whoami", "add_note"]);
    const who = await (await rpc(tokens.access_token, "tools/call", { name: "whoami", arguments: { reason: "مين أنا؟" } })).json();
    assert.deepEqual(JSON.parse(who.result.content[0].text), { id: "1", name: "Owner" });
    const note = await (await rpc(tokens.access_token, "tools/call", { name: "add_note", arguments: { text: "hi", reason: "add a note" } })).json();
    assert.equal(note.result.isError, false);
    assert.equal(host.notes.length, 1);

    // ---- activity log: connect events and both calls, with reason and user name
    const log = await (await fetch(`${base}/admin/activity?limit=50`)).json();
    const calls = log.rows.filter((r) => r.event === "tool_call");
    assert.deepEqual(calls.map((r) => [r.tool, r.is_write, r.outcome, r.user_name]), [
      ["add_note", true, "ok", "Owner"],
      ["whoami", false, "ok", "Owner"],
    ]);
    assert.equal(calls[1].reason, "مين أنا؟");
    assert.equal(calls[0].result_excerpt, '{\n "id": 1\n}');
    assert.equal(calls[0].client_name, "Claude");
    assert.ok(log.rows.some((r) => r.event === "connect" && r.client_name === "Claude"));

    // ---- a permission refusal is a readable tool result, and logged
    const code4 = await login("Clerk", "clerk-pw");
    const clerk = await (await exchange(code4)).json();
    const refused = await (await rpc(clerk.access_token, "tools/call", { name: "add_note", arguments: { text: "x" } })).json();
    assert.equal(refused.result.isError, true);
    assert.match(refused.result.content[0].text, /Forbidden/);
    const clerkLog = await (await fetch(`${base}/admin/activity?user_id=2&event=tool_call`)).json();
    assert.equal(clerkLog.rows[0].outcome, "error");

    // ---- refresh rotation
    const refresh = (rt, cid = client.client_id) => fetch(`${base}/oauth/token`, form({ grant_type: "refresh_token", refresh_token: rt, client_id: cid }));
    const wrongClient = await refresh(tokens.refresh_token, other.client_id);
    assert.equal(wrongClient.status, 400);
    assert.equal((await rpc(tokens.access_token, "ping")).status, 200, "another client's refresh attempt touches nothing");
    const rotated = await (await refresh(tokens.refresh_token)).json();
    assert.ok(rotated.access_token && rotated.access_token !== tokens.access_token);
    assert.equal((await rpc(tokens.access_token, "ping")).status, 401, "old access token's session is gone");
    assert.equal((await rpc(rotated.access_token, "ping")).status, 200);
    assert.equal((await refresh(tokens.refresh_token)).status, 400, "old refresh token is single use");

    // ---- a deactivated user is cut off at once and cannot refresh
    host.users.get("2").active = false;
    assert.equal((await rpc(clerk.access_token, "ping")).status, 401);
    assert.equal((await refresh(clerk.refresh_token)).status, 400);
    host.users.get("2").active = true;

    // ---- revocation: a refresh token, an access token, and never a browser session
    const revoke = (token) => fetch(`${base}/oauth/revoke`, form({ token }));
    const browser = await host.hooks.createSession("1", { label: "Chrome" });
    assert.equal((await revoke(browser.token)).status, 200);
    assert.ok(host.sessions.has(browser.sessionId), "a browser session is never revoked by /oauth/revoke");

    assert.equal((await revoke(rotated.access_token)).status, 200);
    assert.equal((await rpc(rotated.access_token, "ping")).status, 401);
    assert.equal((await refresh(rotated.refresh_token)).status, 400, "revoking the access token revokes its refresh token");

    const code5 = await login("Owner", "right-pw");
    const fresh = await (await exchange(code5)).json();
    assert.equal((await revoke(fresh.refresh_token)).status, 200);
    assert.equal((await rpc(fresh.access_token, "ping")).status, 401, "revoking the refresh token ends its session");
    assert.equal((await revoke("garbage")).status, 200);

    // ---- purge: expired codes and dead refresh tokens go, live ones stay
    const code6 = await login("Owner", "right-pw");
    const keep = await (await exchange(code6)).json();
    await db.pool.query("UPDATE oauth_codes SET expires_at = NOW() - INTERVAL 2 DAY");
    await db.pool.query("UPDATE oauth_refresh_tokens SET revoked_at = NOW() - INTERVAL 8 DAY WHERE revoked_at IS NOT NULL");
    const purged = await connector.purgeExpired();
    assert.ok(purged.codes >= 6);
    assert.ok(purged.refreshTokens >= 3);
    const [[{ live }]] = await db.pool.query("SELECT COUNT(*) AS live FROM oauth_refresh_tokens WHERE revoked_at IS NULL");
    assert.equal(Number(live), 1, "only the newest login's refresh token is left");
    assert.equal((await rpc(keep.access_token, "ping")).status, 200);
  } finally {
    await stop();
  }
});

// The host failing mid-operation (deploying, PHP-FPM busy behind
// createHttpHooks, a wrong hook secret) must never burn a refresh token or
// turn a revocation into a silent no-op. Hooks are swapped for throwing ones
// one step at a time.
test("a failing host never burns a refresh token or drops a revocation", { skip }, async () => {
  const { db, host, base, connector, form, rpc, stop } = await startStack();
  const real = { ...host.hooks };
  const hostDown = (name, { times = Infinity } = {}) => {
    let left = times;
    host.hooks[name] = async (...args) => {
      if (left-- > 0) throw new Error(`host down (${name})`);
      return real[name](...args);
    };
  };
  const restore = () => Object.assign(host.hooks, real);
  const liveRefreshRows = async () => {
    const [[{ n }]] = await db.pool.query("SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE revoked_at IS NULL");
    return Number(n);
  };

  try {
    const client = await (await fetch(`${base}/oauth/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"], client_name: "Claude" }) })).json();
    const verifier = crypto.randomBytes(48).toString("base64url");
    const authParams = {
      client_id: client.client_id,
      redirect_uri: "https://claude.ai/api/mcp/auth_callback",
      response_type: "code",
      state: "st",
      code_challenge: challengeFor(verifier),
      code_challenge_method: "S256",
    };
    async function connect() {
      const ok = await fetch(`${base}/oauth/authorize`, form({ ...authParams, identifier: "Owner", password: "right-pw", action: "password" }));
      const code = new URL(ok.headers.get("location")).searchParams.get("code");
      const res = await fetch(`${base}/oauth/token`, form({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: client.client_id, redirect_uri: authParams.redirect_uri }));
      assert.equal(res.status, 200);
      return res.json();
    }
    const refresh = (rt) => fetch(`${base}/oauth/token`, form({ grant_type: "refresh_token", refresh_token: rt, client_id: client.client_id }));
    const revoke = (token) => fetch(`${base}/oauth/revoke`, form({ token }));

    // ---- rotation: createSession throws → a server error, never invalid_grant, and the token still works
    const a = await connect();
    hostDown("createSession", { times: 1 });
    const failed = await refresh(a.refresh_token);
    assert.equal(failed.status, 500);
    assert.equal((await failed.json()).error, "server_error");
    assert.equal((await rpc(a.access_token, "ping")).status, 200, "a failed rotation leaves the current access token alone");
    assert.equal(host.sessions.size, 1, "no session was left behind");
    const a2res = await refresh(a.refresh_token);
    assert.equal(a2res.status, 200, "the same refresh token works once the host is back");
    const a2 = await a2res.json();
    assert.equal((await rpc(a2.access_token, "ping")).status, 200);
    assert.equal((await rpc(a.access_token, "ping")).status, 401, "a successful rotation still ends the old session");
    assert.equal((await refresh(a.refresh_token)).status, 400, "and the old refresh token is still single use");

    // ---- rotation: isUserActive throws → same
    hostDown("isUserActive", { times: 1 });
    assert.equal((await refresh(a2.refresh_token)).status, 500);
    assert.equal((await rpc(a2.access_token, "ping")).status, 200);
    const a3 = await (await refresh(a2.refresh_token)).json();
    assert.equal((await rpc(a3.access_token, "ping")).status, 200);
    assert.equal(host.sessions.size, 1);

    // ---- rotation: deleting the old session fails after the new pair is committed → the client still gets it
    hostDown("deleteSession", { times: 1 });
    const a4res = await refresh(a3.refresh_token);
    assert.equal(a4res.status, 200, "a failure after the commit point must not lose the new pair");
    const a4 = await a4res.json();
    assert.equal((await rpc(a4.access_token, "ping")).status, 200);
    assert.equal((await refresh(a3.refresh_token)).status, 400);
    restore();

    // ---- two concurrent rotations of one token: exactly one wins, the loser leaves nothing behind
    const sessionsBefore = host.sessions.size;
    const race = await Promise.all([refresh(a4.refresh_token), refresh(a4.refresh_token)]);
    assert.deepEqual(race.map((r) => r.status).sort(), [200, 400]);
    const winner = await race.find((r) => r.status === 200).json();
    assert.equal((await rpc(winner.access_token, "ping")).status, 200);
    assert.equal((await rpc(a4.access_token, "ping")).status, 401);
    assert.equal(host.sessions.size, sessionsBefore, "the loser's new session was removed");
    assert.equal(await liveRefreshRows(), 1, "only the winner's refresh token is live");

    // ---- revoking an access token with findSessionIdByToken down → 503, and the retry works
    hostDown("findSessionIdByToken");
    const r1 = await revoke(winner.access_token);
    assert.equal(r1.status, 503, "RFC 7009: the client must assume the token still exists");
    assert.ok(r1.headers.get("retry-after"));
    assert.equal((await rpc(winner.access_token, "ping")).status, 200);
    restore();
    assert.equal((await revoke(winner.access_token)).status, 200);
    assert.equal((await rpc(winner.access_token, "ping")).status, 401);
    assert.equal((await refresh(winner.refresh_token)).status, 400);

    // ---- revoking an access token with deleteSession down → 503, and the retry still ends the session
    const b = await connect();
    hostDown("deleteSession");
    assert.equal((await revoke(b.access_token)).status, 503);
    assert.equal((await rpc(b.access_token, "ping")).status, 200);
    restore();
    assert.equal((await revoke(b.access_token)).status, 200);
    assert.equal((await rpc(b.access_token, "ping")).status, 401, "the retry ended the session");
    assert.equal((await refresh(b.refresh_token)).status, 400);

    // ---- deleteSession does its work and then fails (a timeout after the host finished) → the retry still kills the refresh token
    const d = await connect();
    host.hooks.deleteSession = async (id) => {
      await real.deleteSession(id);
      throw new Error("host timed out after deleting");
    };
    assert.equal((await revoke(d.access_token)).status, 503);
    restore();
    assert.equal((await revoke(d.access_token)).status, 200);
    assert.equal((await rpc(d.access_token, "ping")).status, 401);
    assert.equal((await refresh(d.refresh_token)).status, 400, "a half-done revocation still revoked the refresh token");

    // ---- revoking a refresh token with deleteSession down → 503, and the retry still ends the session
    const c = await connect();
    hostDown("deleteSession");
    assert.equal((await revoke(c.refresh_token)).status, 503);
    assert.equal((await rpc(c.access_token, "ping")).status, 200);
    restore();
    assert.equal((await revoke(c.refresh_token)).status, 200);
    assert.equal((await rpc(c.access_token, "ping")).status, 401, "the retry ended the session");
    assert.equal((await refresh(c.refresh_token)).status, 400);

    // ---- same half-done failure on a refresh token
    const e = await connect();
    host.hooks.deleteSession = async (id) => {
      await real.deleteSession(id);
      throw new Error("host timed out after deleting");
    };
    assert.equal((await revoke(e.refresh_token)).status, 503);
    restore();
    assert.equal((await revoke(e.refresh_token)).status, 200);
    assert.equal((await rpc(e.access_token, "ping")).status, 401);
    assert.equal((await refresh(e.refresh_token)).status, 400);

    // ---- a rotation that lands while a revoke waits on the host must lose: no pair outlives the revocation
    const f = await connect();
    let rotation;
    host.hooks.deleteSession = async (id) => {
      host.hooks.deleteSession = real.deleteSession; // only the revoke's call is slow
      rotation = await refresh(f.refresh_token); // the client refreshes while the host is still deleting
      return real.deleteSession(id);
    };
    assert.equal((await revoke(f.refresh_token)).status, 200);
    restore();
    assert.equal(rotation.status, 400, "a refresh token being revoked cannot be rotated");
    assert.equal((await rpc(f.access_token, "ping")).status, 401);
    assert.equal(await liveRefreshRows(), 0, "nothing minted from the revoked token is live");

    // ---- an unknown token is still not an error
    assert.equal((await revoke("garbage")).status, 200);

    // ---- a rotated session whose delete failed is not forgotten by purge: purge
    // retries the delete before dropping the revoked row (the only proof the
    // session was the connector's), and keeps the row while the host is down.
    const leak = async () => {
      const g = await connect();
      hostDown("deleteSession", { times: 1 });
      assert.equal((await refresh(g.refresh_token)).status, 200);
      restore();
      assert.equal((await rpc(g.access_token, "ping")).status, 200, "the failed best-effort delete left the old session alive");
      return g;
    };
    const g = await leak();
    const h = await leak();
    await db.pool.query("UPDATE oauth_refresh_tokens SET revoked_at = NOW() - INTERVAL 8 DAY WHERE revoked_at IS NOT NULL");

    let purgeCalls = 0;
    host.hooks.deleteSession = async () => {
      purgeCalls++;
      throw new Error("host down (deleteSession)");
    };
    await connector.purgeExpired(); // must not throw because the host is down
    restore();
    assert.equal(purgeCalls, 1, "purge stops at the first failure instead of waiting out a timeout per row");
    assert.equal((await rpc(g.access_token, "ping")).status, 200);
    assert.equal((await revoke(h.access_token)).status, 200);
    assert.equal((await rpc(h.access_token, "ping")).status, 401, "a purge that could not reach the host kept the row, so revoke still owns the session");

    const purged = await connector.purgeExpired();
    assert.equal((await rpc(g.access_token, "ping")).status, 401, "purge ended the leaked session before forgetting its row");
    assert.ok(purged.refreshTokens >= 2);
    const [[{ dead }]] = await db.pool.query("SELECT COUNT(*) AS dead FROM oauth_refresh_tokens WHERE revoked_at < NOW() - INTERVAL 7 DAY");
    assert.equal(Number(dead), 0, "every aged revoked row went once its session was ended");
  } finally {
    restore();
    await stop();
  }
});
