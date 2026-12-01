"use strict";

// Ending a user's connector access from the host side, against a real
// MySQL/MariaDB: connector.revokeUser (and the internal HTTP endpoint a
// sidecar serves for it), and the optional tokensValidAfter hook that a
// refresh and a code exchange re-check.
//
//   MCP_KIT_TEST_DB_URL='mysql://user:pass@127.0.0.1:3306/?allowPublicKeyRetrieval=true' npm run test:db

const test = require("node:test");
const assert = require("node:assert/strict");
const { skip, startStack, oauthClient } = require("./helpers/stack");

const SECRET = "r".repeat(40);

const liveRows = async (db, userId) => {
  const [[{ n }]] = await db.pool.query("SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE revoked_at IS NULL AND user_id = ?", [userId]);
  return Number(n);
};
const sessionsOf = (host, userId) => [...host.sessions.values()].filter((s) => s.userId === userId && s.label.startsWith("MCP:")).length;

test("revokeUser ends every connector grant of one user, and only that", { skip }, async () => {
  const stack = await startStack();
  const { db, host, connector, rpc, stop } = stack;
  try {
    const claude = await oauthClient(stack, "Claude");
    const chatgpt = await oauthClient(stack, "ChatGPT");
    const a = await claude.connect();
    const b = await chatgpt.connect();
    const rotated = await (await claude.refresh(a.refresh_token)).json(); // a revoked row from an earlier rotation is in the table too
    const clerk = await claude.connect("Clerk", "clerk-pw");
    const unusedCode = await claude.login();
    const browser = await host.hooks.createSession("1", { label: "Chrome" });

    const out = await connector.revokeUser("1");
    assert.equal(out.refreshTokens, 2);
    assert.equal(out.codes, 1);
    assert.equal(out.sessionsDeleted, true);
    assert.equal(sessionsOf(host, "1"), 0);
    assert.equal(await liveRows(db, "1"), 0);

    assert.equal((await rpc(rotated.access_token, "ping")).status, 401, "access tokens are dead");
    assert.equal((await rpc(b.access_token, "ping")).status, 401);
    assert.equal((await claude.refresh(rotated.refresh_token)).status, 400, "refresh tokens are dead");
    assert.equal((await chatgpt.refresh(b.refresh_token)).status, 400);
    assert.equal((await claude.exchange(unusedCode)).status, 400, "a code issued before the revoke cannot be redeemed after it");
    assert.equal(sessionsOf(host, "1"), 0, "and it minted nothing");

    assert.ok(host.sessions.has(browser.sessionId), "the user's browser session is the host's business");
    assert.equal((await rpc(clerk.access_token, "ping")).status, 200, "another user is untouched");
    assert.equal((await claude.refresh(clerk.refresh_token)).status, 200);

    // Nothing left to do: not an error, and a number id is the same user.
    assert.deepEqual(await connector.revokeUser(1), { refreshTokens: 0, codes: 0, sessionIds: out.sessionIds, sessionsDeleted: true });
    assert.deepEqual(await connector.revokeUser("no-such-user"), { refreshTokens: 0, codes: 0, sessionIds: [], sessionsDeleted: true });
    await assert.rejects(connector.revokeUser(""), /userId/);
    await assert.rejects(connector.revokeUser(null), /userId/);
    await assert.rejects(connector.revokeUser("x".repeat(65)), /userId/);

    // The user can connect again afterwards.
    const again = await claude.connect();
    assert.equal((await rpc(again.access_token, "ping")).status, 200);
  } finally {
    await stop();
  }
});

test("revokeUser that fails half way throws, and the retry finishes the job", { skip }, async () => {
  const stack = await startStack();
  const { db, host, connector, rpc, stop } = stack;
  const real = { ...host.hooks };
  try {
    const claude = await oauthClient(stack);
    const a = await claude.connect();
    const b = await claude.connect();

    // The host deletes the first session and then stops answering.
    let calls = 0;
    host.hooks.deleteSession = async (id) => {
      if (++calls > 1) throw new Error("host down");
      return real.deleteSession(id);
    };
    await assert.rejects(connector.revokeUser("1"), /host down/);
    assert.equal(await liveRows(db, "1"), 0, "the refresh tokens went first, so nothing can be rotated meanwhile");
    assert.equal((await claude.refresh(a.refresh_token)).status, 400);
    assert.equal((await claude.refresh(b.refresh_token)).status, 400);
    assert.equal(sessionsOf(host, "1"), 1, "one session is still alive: the call must not have reported success");

    Object.assign(host.hooks, real);
    const retry = await connector.revokeUser("1");
    assert.equal(retry.refreshTokens, 0, "nothing new to revoke");
    assert.equal(retry.sessionIds.length, 2, "but the sessions of the rows just revoked are ended again");
    assert.equal(sessionsOf(host, "1"), 0);
    assert.equal((await rpc(a.access_token, "ping")).status, 401);
    assert.equal((await rpc(b.access_token, "ping")).status, 401);
  } finally {
    await stop();
  }
});

test("revokeUser with deleteSessions: false leaves the sessions to the host and says which", { skip }, async () => {
  const stack = await startStack();
  const { host, connector, rpc, stop } = stack;
  try {
    const claude = await oauthClient(stack);
    const a = await claude.connect();
    let deletes = 0;
    const realDelete = host.hooks.deleteSession;
    host.hooks.deleteSession = async (id) => (deletes++, realDelete(id));

    const out = await connector.revokeUser("1", { deleteSessions: false });
    assert.equal(out.sessionsDeleted, false);
    assert.equal(out.refreshTokens, 1);
    assert.equal(deletes, 0, "the host was not called back");
    assert.deepEqual(out.sessionIds, [...host.sessions.keys()]);
    assert.equal((await claude.refresh(a.refresh_token)).status, 400, "the grant is gone");
    assert.equal((await rpc(a.access_token, "ping")).status, 200, "the session is the host's to delete");
  } finally {
    await stop();
  }
});

test("a rotation racing revokeUser never leaves a live pair behind", { skip }, async () => {
  // Pauses the single-use claim of a rotation, so revokeUser can run between
  // the new pair being minted and the old token being claimed.
  let pauseClaim = null;
  const wrapDb = (pool) => ({
    query: async (sql, params) => {
      if (pauseClaim && /UPDATE oauth_refresh_tokens SET revoked_at = NOW\(\)\s+WHERE token_hash = \? AND client_id = \?/.test(sql)) {
        const gate = pauseClaim;
        pauseClaim = null;
        gate.reached();
        await gate.release;
      }
      return pool.query(sql, params);
    },
  });
  const stack = await startStack({ wrapDb });
  const { db, host, connector, rpc, stop } = stack;
  const real = { ...host.hooks };
  try {
    const claude = await oauthClient(stack);

    // 1) revokeUser runs after the rotation minted its new pair, before it claimed the old token.
    const a = await claude.connect();
    let reached, open;
    const atClaim = new Promise((r) => (reached = r));
    pauseClaim = { reached, release: new Promise((r) => (open = r)) };
    const rotation = claude.refresh(a.refresh_token);
    await atClaim;
    assert.equal(sessionsOf(host, "1"), 2, "the rotation has minted its new session");
    try {
      await connector.revokeUser("1");
    } finally {
      open(); // never leave the rotation parked if the revoke throws
    }
    const res = await rotation;
    assert.equal(res.status, 400, "the rotation lost its claim");
    assert.equal(sessionsOf(host, "1"), 0);
    assert.equal(await liveRows(db, "1"), 0);
    assert.equal((await rpc(a.access_token, "ping")).status, 401);

    // 2) revokeUser runs while the rotation is still waiting for the host to mint the session.
    const b = await claude.connect();
    let entered, finish;
    const inCreate = new Promise((r) => (entered = r));
    const hold = new Promise((r) => (finish = r));
    host.hooks.createSession = async (...args) => {
      host.hooks.createSession = real.createSession;
      entered();
      await hold;
      return real.createSession(...args);
    };
    const rotation2 = claude.refresh(b.refresh_token);
    await inCreate;
    try {
      await connector.revokeUser("1");
    } finally {
      finish();
    }
    const res2 = await rotation2;
    assert.equal(res2.status, 400);
    assert.equal(sessionsOf(host, "1"), 0, "the pair minted after the revoke was discarded");
    assert.equal(await liveRows(db, "1"), 0);
  } finally {
    Object.assign(host.hooks, real);
    await stop();
  }
});

test("tokensValidAfter: a grant made before the cut-off cannot refresh; one made after it can", { skip }, async () => {
  const stack = await startStack();
  const { db, host, rpc, stop } = stack;
  try {
    const claude = await oauthClient(stack);
    const dbNow = async () => Number((await db.pool.query("SELECT UNIX_TIMESTAMP(NOW()) AS t"))[0][0].t);
    const issuedAt = async () => Number((await db.pool.query("SELECT MAX(UNIX_TIMESTAMP(created_at)) AS t FROM oauth_refresh_tokens WHERE revoked_at IS NULL AND user_id = '1'"))[0][0].t);
    let validAfter = null;
    const asked = [];
    host.hooks.tokensValidAfter = async (userId) => (asked.push(userId), validAfter);

    // no cut-off: as before
    const a = await claude.connect();
    const a2 = await (await claude.refresh(a.refresh_token)).json();
    assert.ok(a2.refresh_token);
    assert.deepEqual([...new Set(asked)], ["1"], "asked with the user id, as a string");

    // a cut-off in the past: the grant is newer, so it refreshes
    validAfter = (await dbNow()) - 3600;
    const a3res = await claude.refresh(a2.refresh_token);
    assert.equal(a3res.status, 200);
    const a3 = await a3res.json();

    // the password changes now: every grant up to this second is refused, and it is over for good
    validAfter = await issuedAt();
    const refused = await claude.refresh(a3.refresh_token);
    assert.equal(refused.status, 400, "same second as the cut-off is refused");
    assert.equal((await refused.json()).error, "invalid_grant");
    assert.equal((await rpc(a3.access_token, "ping")).status, 401, "its session went with it");
    validAfter = null;
    assert.equal((await claude.refresh(a3.refresh_token)).status, 400, "a refused token stays dead even if the host changes its mind");

    // a Date and an ISO string work like a number
    const b = await claude.connect();
    validAfter = new Date(((await dbNow()) - 3600) * 1000);
    const b2 = await (await claude.refresh(b.refresh_token)).json();
    validAfter = new Date(((await dbNow()) + 3600) * 1000).toISOString();
    assert.equal((await claude.refresh(b2.refresh_token)).status, 400);

    // a code issued before the cut-off cannot be exchanged after it
    validAfter = null;
    const code = await claude.login();
    validAfter = (await dbNow()) + 5;
    const ex = await claude.exchange(code);
    assert.equal(ex.status, 400);
    assert.equal((await ex.json()).error, "invalid_grant");
    assert.equal(sessionsOf(host, "1"), 0, "nothing was minted for it");
  } finally {
    await stop();
  }
});

test("tokensValidAfter that throws or answers in the wrong unit is a server error, never a yes and never a burnt token", { skip }, async () => {
  const stack = await startStack();
  const { host, rpc, stop } = stack;
  try {
    const claude = await oauthClient(stack);
    const a = await claude.connect();
    const bad = [
      async () => {
        throw new Error("host down");
      },
      async () => Date.now(), // milliseconds
      async () => 0,
      async () => "2027-01-15 08:00:00", // no zone
      async () => true,
    ];
    for (const hook of bad) {
      host.hooks.tokensValidAfter = hook;
      const res = await claude.refresh(a.refresh_token);
      assert.equal(res.status, 500, String(hook));
      assert.equal((await res.json()).error, "server_error");
      assert.equal((await rpc(a.access_token, "ping")).status, 200, "the access token is untouched");
      assert.equal(sessionsOf(host, "1"), 1, "no new session was minted");
    }
    host.hooks.tokensValidAfter = async () => null;
    assert.equal((await claude.refresh(a.refresh_token)).status, 200, "the same refresh token works once the hook answers");
  } finally {
    await stop();
  }
});

test("the internal revokeUser endpoint does the same over HTTP, and answers 503 while the host is down", { skip }, async () => {
  const stack = await startStack();
  const { host, base, connector, rpc, stop } = stack;
  const real = { ...host.hooks };
  try {
    host.app.use("/internal/mcp", connector.internalRouter({ secret: SECRET }));
    const post = (body, secret = SECRET) =>
      fetch(`${base}/internal/mcp/revokeUser`, { method: "POST", headers: { "content-type": "application/json", "X-MCP-Hook-Secret": secret }, body: JSON.stringify(body) });
    const claude = await oauthClient(stack);
    const a = await claude.connect();

    assert.equal((await post({ userId: "1" }, "w".repeat(40))).status, 403);
    assert.equal((await rpc(a.access_token, "ping")).status, 200, "a wrong secret revokes nothing");

    host.hooks.deleteSession = async () => {
      throw new Error("host down");
    };
    const down = await post({ userId: "1" });
    assert.equal(down.status, 503);
    assert.ok(down.headers.get("retry-after"));
    assert.deepEqual(await down.json(), { error: "temporarily_unavailable" });
    Object.assign(host.hooks, real);

    const ok = await post({ userId: 1 });
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("cache-control"), "no-store");
    const { result } = await ok.json();
    assert.deepEqual({ ...result, sessionIds: result.sessionIds.length }, { refreshTokens: 0, codes: 0, sessionIds: 1, sessionsDeleted: true });
    assert.equal((await rpc(a.access_token, "ping")).status, 401);
    assert.equal((await claude.refresh(a.refresh_token)).status, 400);

    const b = await claude.connect();
    const kept = await (await post({ userId: "1", deleteSessions: false })).json();
    assert.equal(kept.result.sessionsDeleted, false);
    assert.equal(kept.result.refreshTokens, 1);
    assert.equal((await rpc(b.access_token, "ping")).status, 200);
  } finally {
    Object.assign(host.hooks, real);
    await stop();
  }
});
