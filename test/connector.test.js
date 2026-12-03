"use strict";

// createConnector wiring and the HTTP behaviour that needs no database: an
// unknown or missing client_id is rejected before any query, and the fake db
// below answers "no such client".

const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const { createConnector, defineTool, HOOKS, loginPage, oauthCore } = require("..");
const { safeValues } = require("../lib/oauthRouter");

const tool = defineTool({ name: "whoami", description: "who", handler: async (_a, ctx) => ctx.user });
const fakeDb = { query: async () => [[]] };
const hooks = Object.fromEntries(HOOKS.map((h) => [h, async () => null]));
const quiet = { log() {}, error() {} };

function connector(extra = {}) {
  return createConnector({ db: fakeDb, hooks, tools: [tool], server: { name: "demo", title: "Demo" }, logger: quiet, ...extra });
}

async function withApp(c, fn) {
  const app = express();
  app.use(c.oauthRouter);
  app.use("/mcp", c.mcpRouter);
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    await fn(`http://127.0.0.1:${server.address().port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("createConnector refuses missing hooks, db, tools or server name", () => {
  const { checkLogin, ...five } = hooks;
  assert.throws(() => createConnector({ db: fakeDb, hooks: five, tools: [tool], server: { name: "x" } }), /checkLogin/);
  assert.throws(() => createConnector({ hooks, tools: [tool], server: { name: "x" } }), /db/);
  assert.throws(() => createConnector({ db: fakeDb, hooks, tools: [], server: { name: "x" } }), /tools/);
  assert.throws(() => createConnector({ db: fakeDb, hooks, tools: [tool], server: {} }), /server.name/);
  assert.equal(connector({ activity: false }).activityRouter, null);
  // 1.0: the router exists only with the hook that guards it (it was open in 0.x).
  assert.ok(connector({ hooks: { ...hooks, authorizeActivityAccess: async () => null } }).activityRouter);
});

test("the login page refuses to be framed, and a bad client gets an error page, never a redirect", async () => {
  assert.equal(oauthCore.NO_FRAMING_HEADERS["Content-Security-Policy"], "frame-ancestors 'none'");
  await withApp(connector({ loginPage: { locale: "ar" } }), async (base) => {
    const get = await fetch(`${base}/oauth/authorize?client_id=nope&redirect_uri=https://evil.example/cb`, { redirect: "manual" });
    assert.equal(get.status, 400);
    assert.equal(get.headers.get("content-security-policy"), "frame-ancestors 'none'");
    assert.equal(get.headers.get("x-frame-options"), "DENY");
    assert.match(await get.text(), /client_id غير معروف/);

    const post = await fetch(`${base}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "response_type=code",
    });
    assert.equal(post.status, 400);
    assert.equal(post.headers.get("x-frame-options"), "DENY");
  });
});

test("discovery points at the configured origin and mcp path", async () => {
  await withApp(connector({ publicOrigin: "https://api.example.com/", oauth: { scope: "demo" } }), async (base) => {
    const as = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
    assert.equal(as.issuer, "https://api.example.com");
    assert.deepEqual(as.scopes_supported, ["demo"]);
    const pr = await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json();
    assert.equal(pr.resource, "https://api.example.com/mcp");
    assert.equal(pr.resource_name, "Demo");
  });
});

test("/mcp without a valid token answers 401 with the resource_metadata pointer; GET is 405", async () => {
  await withApp(connector({ publicOrigin: "https://api.example.com" }), async (base) => {
    const r = await fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(r.status, 401);
    assert.equal(r.headers.get("www-authenticate"), 'Bearer realm="demo", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp"');
    const bad = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: "Bearer x", "content-type": "application/json" }, body: "{}" });
    assert.equal(bad.status, 401);
    assert.equal((await fetch(`${base}/mcp`)).status, 405);
  });
});

test("the default login page escapes the client name and shows the redirect host", () => {
  const html = loginPage.renderDefaultLoginPage({
    params: { client_id: "c", redirect_uri: "https://claude.ai/api/mcp/auth_callback", state: '"><script>' },
    clientName: "<img src=x onerror=alert(1)>",
    options: { appName: "Demo", locale: "en" },
  });
  assert.ok(!html.includes("<img src=x"));
  assert.ok(html.includes("&lt;img src=x"));
  assert.ok(html.includes("claude.ai"));
  assert.ok(html.includes('value="&quot;&gt;&lt;script&gt;"'));
});

test("safeValues never echoes passwords, codes or tokens back into the form", () => {
  assert.deepEqual(safeValues({ identifier: "a@b.c", password: "x", code: "123456", otp_code: "1", step: "otp" }), { identifier: "a@b.c", step: "otp" });
});

test("/mcp answers 503, not 401, when verifyToken throws (the host is down, the token is not dead)", async () => {
  const down = { ...hooks, verifyToken: async () => { throw new Error("ECONNREFUSED"); } };
  await withApp(connector({ hooks: down }), async (base) => {
    const r = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: "Bearer x", "content-type": "application/json" }, body: '{"jsonrpc":"2.0","id":1,"method":"ping"}' });
    assert.equal(r.status, 503);
    assert.equal(r.headers.get("www-authenticate"), null, "an outage must not start the client's OAuth flow");
    assert.ok(r.headers.get("retry-after"));
    const body = await r.json();
    assert.equal(body.id, 1);
    assert.ok(body.error);
  });
});

test("an optional hook must be a function when given; the six stay required", () => {
  assert.throws(() => connector({ hooks: { ...hooks, tokensValidAfter: "2027-01-01" } }), /tokensValidAfter/);
  assert.throws(() => connector({ hooks: { ...hooks, authorizeActivityAccess: true } }), /authorizeActivityAccess/);
  assert.ok(connector({ hooks: { ...hooks, tokensValidAfter: async () => null } }));
  assert.deepEqual(HOOKS, ["createSession", "verifyToken", "deleteSession", "isUserActive", "findSessionIdByToken", "checkLogin"]);
});

// ---- the internal router (sidecar: the host calls the connector) -------------

const INTERNAL_SECRET = "i".repeat(40);

async function withInternal(c, fn) {
  const app = express();
  app.use("/internal/mcp", c.internalRouter({ secret: INTERNAL_SECRET }));
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const post = (path, body, secret = INTERNAL_SECRET) =>
    fetch(`http://127.0.0.1:${server.address().port}/internal/mcp/${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(secret === null ? {} : { "X-MCP-Hook-Secret": secret }) },
      body: JSON.stringify(body),
    });
  try {
    await fn(post);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("the internal router refuses to exist without a real secret", () => {
  const c = connector();
  assert.throws(() => c.internalRouter(), /secret/);
  assert.throws(() => c.internalRouter({ secret: "short" }), /secret/);
  assert.throws(() => c.internalRouter({ secret: "x".repeat(31) }), /secret/);
});

test("the internal router answers nothing without the shared secret, before it reads the body", async () => {
  const queries = [];
  const c = connector({ db: { query: async (sql) => (queries.push(sql), [[]]) } });
  await withInternal(c, async (post) => {
    for (const secret of [null, "", "wrong", INTERNAL_SECRET.slice(1), `${INTERNAL_SECRET}x`]) {
      const r = await post("revokeUser", { userId: "5" }, secret);
      assert.equal(r.status, 403, JSON.stringify(secret));
      assert.deepEqual(await r.json(), { error: "forbidden" });
    }
    assert.equal((await post("revokeUser", "{not json", "wrong")).status, 403);
    assert.equal(queries.length, 0);
    assert.equal((await post("nope", {})).status, 404);
  });
});

test("the internal revokeUser refuses a missing or malformed user id", async () => {
  const queries = [];
  const c = connector({ db: { query: async (sql) => (queries.push(sql), [[]]) } });
  await withInternal(c, async (post) => {
    for (const body of [{}, { userId: "" }, { userId: null }, { userId: { a: 1 } }, { userId: "x".repeat(65) }, { userId: "5", deleteSessions: "no" }, []]) {
      assert.equal((await post("revokeUser", body)).status, 400, JSON.stringify(body));
    }
    assert.equal(queries.length, 0);
  });
});

// ---- who may read the activity log -------------------------------------------

async function withActivity(c, fn) {
  const app = express();
  app.use("/activity", c.activityRouter);
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    await fn((qs = "", headers = {}) => fetch(`http://127.0.0.1:${server.address().port}/activity${qs}`, { headers }));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function recordingDb() {
  const queries = [];
  return { queries, query: async (sql, params) => (queries.push({ sql, params }), [[]]) };
}

test("with authorizeActivityAccess the router lets nobody in unless the hook says who they are", async () => {
  const db = recordingDb();
  let answer;
  const c = connector({ db, hooks: { ...hooks, authorizeActivityAccess: async () => answer } });
  await withActivity(c, async (get) => {
    for (const no of [null, undefined, false, "yes", 1, {}, [], { scope: "admin" }, { scope: "own" }, { scope: "own", userId: "" }, { scope: "own", userId: "a b" }, { scope: "own", userId: { $ne: 1 } }, { all: true }]) {
      answer = no;
      const r = await get("?user_id=9");
      assert.equal(r.status, 403, JSON.stringify(no));
      assert.deepEqual(await r.json(), { error: "Forbidden." });
    }
    assert.equal(db.queries.length, 0, "a refused request never reaches the table");
  });
});

test("the activity router fails closed when the hook throws: 503, no rows, no query", async () => {
  const db = recordingDb();
  const c = connector({
    db,
    hooks: {
      ...hooks,
      authorizeActivityAccess: async () => {
        throw new Error("host down");
      },
    },
  });
  await withActivity(c, async (get) => {
    const r = await get();
    assert.equal(r.status, 503);
    assert.ok(r.headers.get("retry-after"));
    assert.equal((await r.json()).rows, undefined);
    assert.equal(db.queries.length, 0);
  });
});

test("an admin sees everything and may filter by user; anyone else sees only their own rows, whatever they ask for", async () => {
  const db = recordingDb();
  const seen = [];
  const c = connector({
    db,
    hooks: {
      ...hooks,
      authorizeActivityAccess: async (req) => {
        seen.push(req.get("authorization"));
        if (req.get("authorization") === "Bearer admin") return { scope: "all" };
        if (req.get("authorization") === "Bearer legacy-admin") return true;
        if (req.get("authorization") === "Bearer clerk") return { scope: "own", userId: 7 };
        return null;
      },
    },
  });
  await withActivity(c, async (get) => {
    const admin = await get("", { authorization: "Bearer admin" });
    assert.equal(admin.status, 200);
    assert.equal(admin.headers.get("cache-control"), "no-store");
    assert.deepEqual(await admin.json(), { rows: [], next_before_id: null });
    assert.ok(!/user_id = \?/.test(db.queries[0].sql), "no user filter for an admin");

    await get("?user_id=9", { authorization: "Bearer legacy-admin" });
    assert.deepEqual(db.queries[1].params.slice(0, 1), ["9"], "an admin's own filter is honoured");

    for (const qs of ["", "?user_id=9", "?user_id=9&user_id=1", "?user_id[]=9", "?tool=x&user_id=1"]) {
      db.queries.length = 0;
      assert.equal((await get(qs, { authorization: "Bearer clerk" })).status, 200);
      assert.match(db.queries[0].sql, /l\.user_id = \?/, qs);
      assert.ok(db.queries[0].params.includes("7"), qs);
      assert.ok(!db.queries[0].params.includes("9") && !db.queries[0].params.includes("1"), `${qs}: only the caller's own id reaches SQL`);
    }
    assert.equal((await get("", { authorization: "Bearer nobody" })).status, 403);
    assert.deepEqual(seen.slice(0, 2), ["Bearer admin", "Bearer legacy-admin"], "the hook gets the request");
  });
});

test("without authorizeActivityAccess there is no activity router to mount: reading it throws, and nothing is served open", async () => {
  const db = recordingDb();
  const c = connector({ db });
  assert.throws(() => c.activityRouter, /authorizeActivityAccess/);
  assert.throws(() => c.activity.router(), /authorize/);
  assert.throws(() => c.activity.router({ authorize: true }), /authorize/);
  assert.equal(c.activity.guardedRouter, undefined, "one way to build it");
  // Mounting is what fails, at startup; the connector itself and the log still work without the hook.
  assert.throws(() => express().use("/activity", c.activityRouter), /authorizeActivityAccess/);
  assert.ok(c.mcpRouter && c.oauthRouter);
  await c.activity.recordSafe({ event: "connect", user_id: 1, outcome: "ok" });
  assert.match(db.queries[0].sql, /INSERT INTO mcp_activity_log/);
  assert.deepEqual(await c.activity.list({ limit: 5 }), { rows: [], next_before_id: null });

  assert.equal(connector({ activity: false }).activityRouter, null, "no log, no router, no error");
  const guarded = connector({ db, hooks: { ...hooks, authorizeActivityAccess: async () => null } });
  assert.equal(guarded.activityRouter, guarded.activityRouter, "one router, however often it is read");
});

test("a store written to the 0.2 interface (no grantStillValid) still exchanges a code", async () => {
  const { createOAuthRouter, memoryRateLimit } = require("..");
  const crypto = require("crypto");
  const verifier = "v".repeat(50);
  const store = {
    getClient: async () => ({ client_id: "c1", client_name: "Claude", redirect_uris: [] }),
    consumeCode: async () => ({ client_id: "c1", user_id: "5", redirect_uri: "https://x/cb", code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"), scope: "mcp" }),
    issueTokens: async () => ({ access_token: "a", token_type: "Bearer", refresh_token: "r" }),
  };
  const app = express();
  app.use(createOAuthRouter({ store, hooks, rateLimit: memoryRateLimit, logger: quiet }));
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code: "x", code_verifier: verifier, client_id: "c1" }).toString(),
    });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).access_token, "a");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("oauth.allowedRedirectHosts: a bad list fails at startup; registration refuses other hosts before any insert", async () => {
  assert.throws(() => connector({ oauth: { allowedRedirectHosts: [] } }), /allowedRedirectHosts/);
  assert.throws(() => connector({ oauth: { allowedRedirectHosts: ["https://claude.ai"] } }), /allowedRedirectHosts/);
  const inserts = [];
  const db = { query: async (sql) => (/INSERT INTO oauth_clients/.test(sql) && inserts.push(sql), [[]]) };
  await withApp(connector({ db, oauth: { allowedRedirectHosts: ["claude.ai"] } }), async (base) => {
    const register = (uri) =>
      fetch(`${base}/oauth/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [uri] }) });
    const bad = await register("https://evil.example/cb");
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error, "invalid_client_metadata");
    assert.equal(inserts.length, 0);
    assert.equal((await register("https://claude.ai/api/mcp/auth_callback")).status, 201);
    assert.equal(inserts.length, 1);
  });
});
