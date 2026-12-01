"use strict";

// createHttpHooks against a real local HTTP server playing the host (a PHP
// app in the sidecar setup). Each case sets what the "host" answers.

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { createHttpHooks, HOOKS, SECRET_HEADER } = require("..");

const SECRET = "s".repeat(40);

/** Starts a host whose handler gets { hook, body, headers } and returns { status, json?, raw?, delayMs?, headers? }. */
async function withHost(handler, fn) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", async () => {
      const hook = req.url.split("/").pop();
      const call = { hook, path: req.url, method: req.method, headers: req.headers, body: data ? JSON.parse(data) : undefined };
      seen.push(call);
      const out = handler(call);
      if (out.delayMs) await new Promise((r) => setTimeout(r, out.delayMs));
      res.writeHead(out.status || 200, { "Content-Type": "application/json", ...(out.headers || {}) });
      res.end(out.raw !== undefined ? out.raw : JSON.stringify(out.json));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}/internal/mcp-hooks`;
  try {
    await fn(base, seen);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

const ok = (result) => ({ json: { result } });

test("returns exactly the six hooks the connector requires", () => {
  const hooks = createHttpHooks({ base: "http://127.0.0.1:1/h", secret: SECRET });
  assert.deepEqual(Object.keys(hooks).sort(), [...HOOKS].sort());
});

test("refuses a missing or short secret, and a base that is not http(s)", () => {
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h" }), /secret/);
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h", secret: "short" }), /secret/);
  assert.throws(() => createHttpHooks({ base: "ftp://x/h", secret: SECRET }), /base/);
  assert.throws(() => createHttpHooks({ secret: SECRET }), /base/);
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h?x=1", secret: SECRET }), /base/);
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h#x", secret: SECRET }), /base/);
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h", secret: `${SECRET}\n` }), /secret/);
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h", secret: `${SECRET} x` }), /secret/);
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h", secret: `${SECRET}é` }), /secret/);
});

test("each hook POSTs JSON to <base>/<hook> with the secret header", async () => {
  await withHost(() => ok(null), async (base, seen) => {
    const hooks = createHttpHooks({ base, secret: SECRET });
    await hooks.deleteSession("sess-1");
    assert.equal(seen[0].method, "POST");
    assert.equal(seen[0].path, "/internal/mcp-hooks/deleteSession");
    assert.equal(seen[0].headers[SECRET_HEADER.toLowerCase()], SECRET);
    assert.equal(seen[0].headers["content-type"], "application/json");
    assert.equal(seen[0].headers.authorization, undefined, "the secret must not ride in Authorization");
    assert.deepEqual(seen[0].body, { sessionId: "sess-1" });
  });
});

test("sends each hook's arguments as named JSON fields", async () => {
  const answers = {
    createSession: ok({ sessionId: 7, token: "tok" }),
    verifyToken: ok(null),
    deleteSession: ok(null),
    isUserActive: ok(true),
    findSessionIdByToken: ok(null),
    checkLogin: ok({ error: "no" }),
  };
  await withHost((c) => answers[c.hook], async (base, seen) => {
    const hooks = createHttpHooks({ base, secret: SECRET });
    await hooks.createSession(5, { label: "MCP: Claude", ip: "1.2.3.4" });
    await hooks.verifyToken("tok");
    await hooks.isUserActive("5");
    await hooks.findSessionIdByToken("tok");
    await hooks.checkLogin({ action: "password", fields: { identifier: "a" }, ip: "1.2.3.4", req: { get: () => "UA/1" } });
    const byHook = Object.fromEntries(seen.map((s) => [s.hook, s.body]));
    assert.deepEqual(byHook.createSession, { userId: 5, label: "MCP: Claude", ip: "1.2.3.4" });
    assert.deepEqual(byHook.verifyToken, { token: "tok" });
    assert.deepEqual(byHook.isUserActive, { userId: "5" });
    assert.deepEqual(byHook.findSessionIdByToken, { token: "tok" });
    assert.deepEqual(byHook.checkLogin, { action: "password", fields: { identifier: "a" }, ip: "1.2.3.4", userAgent: "UA/1" });
  });
});

test("unwraps valid results", async () => {
  const answers = {
    createSession: ok({ sessionId: "abc", token: "tok" }),
    verifyToken: ok({ user: { id: 5, name: "Sara", role: "admin" }, sessionId: 9, userAgent: "MCP: Claude" }),
    isUserActive: ok(false),
    findSessionIdByToken: ok(12),
    checkLogin: ok({ userId: 5 }),
  };
  await withHost((c) => answers[c.hook], async (base) => {
    const hooks = createHttpHooks({ base, secret: SECRET });
    assert.deepEqual(await hooks.createSession(5, {}), { sessionId: "abc", token: "tok" });
    assert.deepEqual(await hooks.verifyToken("t"), { user: { id: 5, name: "Sara", role: "admin" }, sessionId: 9, userAgent: "MCP: Claude" });
    assert.equal(await hooks.isUserActive(5), false);
    assert.equal(await hooks.findSessionIdByToken("t"), 12);
    assert.deepEqual(await hooks.checkLogin({ action: "password", fields: {} }), { userId: 5 });
  });
});

test("missing optional arguments are sent as null, never dropped", async () => {
  await withHost(() => ok({ sessionId: 1, token: "t" }), async (base, seen) => {
    const hooks = createHttpHooks({ base, secret: SECRET });
    await hooks.createSession("5");
    assert.deepEqual(seen[0].body, { userId: "5", label: null, ip: null });
  });
  await withHost(() => ok({ error: "no" }), async (base, seen) => {
    const hooks = createHttpHooks({ base, secret: SECRET });
    await hooks.checkLogin({ action: "password", fields: {} });
    assert.deepEqual(seen[0].body, { action: "password", fields: {}, ip: null, userAgent: null });
  });
});

test("false and [] from PHP mean 'no session' for verifyToken and findSessionIdByToken", async () => {
  for (const nothing of [false, []]) {
    await withHost(() => ok(nothing), async (base) => {
      const hooks = createHttpHooks({ base, secret: SECRET });
      assert.equal(await hooks.verifyToken("t"), null);
      assert.equal(await hooks.findSessionIdByToken("t"), null);
    });
  }
});

test("null, false and [] from checkLogin read as an empty outcome (bad login), like a native null", async () => {
  for (const nothing of [null, false, []]) {
    await withHost(() => ok(nothing), async (base) => {
      const hooks = createHttpHooks({ base, secret: SECRET });
      assert.deepEqual(await hooks.checkLogin({ action: "password", fields: {} }), {}, `checkLogin got ${JSON.stringify(nothing)}`);
    });
  }
});

test("takes PHP's encoding of empty arrays and nulls the way PHP sends them", async () => {
  const answers = {
    verifyToken: ok(null),
    checkLogin: ok({ userId: null, error: null, step: "otp", notice: "sent", values: [] }),
  };
  await withHost((c) => answers[c.hook], async (base) => {
    const hooks = createHttpHooks({ base, secret: SECRET });
    assert.equal(await hooks.verifyToken("t"), null);
    assert.deepEqual(await hooks.checkLogin({ action: "send_otp", fields: {} }), { step: "otp", notice: "sent", values: {} });
  });
});

test("fails closed on a malformed answer", async () => {
  const bad = [
    ["isUserActive", ok(1)],
    ["isUserActive", ok("true")],
    ["isUserActive", { json: { active: true } }],
    ["createSession", ok({ sessionId: 1 })],
    ["createSession", ok({ sessionId: 1, token: "" })],
    ["verifyToken", ok({ user: {} })],
    ["verifyToken", ok({ user: [] })],
    ["verifyToken", ok([1])],
    ["verifyToken", ok(true)],
    ["verifyToken", { raw: "<html>oops</html>" }],
    ["verifyToken", { json: null }],
    ["checkLogin", ok("ok")],
    ["checkLogin", ok(true)],
    ["checkLogin", ok([1])],
    ["checkLogin", ok(0)],
    ["checkLogin", { json: null }],
    ["checkLogin", { json: {} }],
  ];
  for (const [hook, answer] of bad) {
    await withHost(() => answer, async (base) => {
      const hooks = createHttpHooks({ base, secret: SECRET });
      const args = { isUserActive: [1], createSession: [1, {}], verifyToken: ["t"], checkLogin: [{ action: "a", fields: {} }] }[hook];
      await assert.rejects(hooks[hook](...args), /mcp-connector-kit: hook/, `${hook} accepted ${JSON.stringify(answer)}`);
    });
  }
});

test("a non-2xx answer throws without leaking the secret or the token", async () => {
  for (const status of [401, 403, 404, 500, 503]) {
    await withHost(() => ({ status, json: { result: true } }), async (base) => {
      const hooks = createHttpHooks({ base, secret: SECRET });
      await assert.rejects(hooks.verifyToken("user-token-xyz"), (err) => {
        assert.match(err.message, new RegExp(`HTTP ${status}`));
        assert.doesNotMatch(err.message, /user-token-xyz/);
        assert.ok(!err.message.includes(SECRET));
        return true;
      });
    });
  }
});

test("a non-200 answer releases its socket at once, not at the timeout", async () => {
  // A host failing under load answers 500 and may keep streaming. The body
  // must be cancelled, or undici holds the socket until the abort fires.
  let closed;
  const socketClosed = new Promise((resolve) => (closed = resolve));
  const server = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.on("close", closed);
      res.writeHead(500, { "Content-Type": "application/json" });
      res.write('{"error":"busy"'); // never ended
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}/h`;
  try {
    const hooks = createHttpHooks({ base, secret: SECRET, timeoutMs: 10_000 });
    await assert.rejects(hooks.isUserActive(1), /hook isUserActive failed: HTTP 500/);
    const outcome = await Promise.race([
      socketClosed.then(() => "closed"),
      new Promise((resolve) => setTimeout(() => resolve("still open"), 1000)),
    ]);
    assert.equal(outcome, "closed", "the host's socket must close well before timeoutMs");
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("a non-200 answer from a fetchImpl with a Node stream body still releases it", async () => {
  // node-fetch and similar give a Readable (destroy), not a web stream (cancel).
  const { Readable } = require("node:stream");
  const body = new Readable({ read() {} });
  const fetchImpl = async () => ({ status: 500, body });
  const hooks = createHttpHooks({ base: "http://127.0.0.1:1/h", secret: SECRET, fetchImpl });
  await assert.rejects(hooks.isUserActive(1), /hook isUserActive failed: HTTP 500/);
  assert.equal(body.destroyed, true);
});

test("does not follow a redirect (the secret and tokens stay on the host)", async () => {
  // The redirect target is live and would answer a valid result, so only
  // refusing to follow can make the call fail and leave /steal untouched.
  const host = (c) =>
    c.path.endsWith("/steal")
      ? ok({ user: { id: 1 } })
      : { status: 307, headers: { Location: `http://${c.headers.host}/steal` }, json: { result: null } };
  await withHost(host, async (base, seen) => {
    const hooks = createHttpHooks({ base, secret: SECRET });
    await assert.rejects(hooks.verifyToken("t"), /mcp-connector-kit: hook verifyToken/);
    assert.deepEqual(seen.map((s) => s.path), ["/internal/mcp-hooks/verifyToken"]);
  });
});

test("times out on a host that does not answer", async () => {
  await withHost(() => ({ delayMs: 300, json: { result: true } }), async (base) => {
    const hooks = createHttpHooks({ base, secret: SECRET, timeoutMs: 50 });
    await assert.rejects(hooks.isUserActive(1), /mcp-connector-kit: hook isUserActive.*Timeout/);
  });
});

test("an unreachable host throws", async () => {
  const hooks = createHttpHooks({ base: "http://127.0.0.1:1/h", secret: SECRET, timeoutMs: 2000 });
  await assert.rejects(hooks.verifyToken("t"), /mcp-connector-kit: hook verifyToken/);
});

test("the per-hook argument and result tables cover exactly HOOKS", () => {
  const { ARGS, RESULT } = require("../lib/httpHooks");
  assert.deepEqual(Object.keys(ARGS).sort(), [...HOOKS].sort());
  assert.deepEqual(Object.keys(RESULT).sort(), [...HOOKS].sort());
});

// ---- optional hooks ---------------------------------------------------------

test("an optional hook is only there when asked for, and an unknown name is refused", () => {
  const { OPTIONAL_HOOKS } = require("..");
  assert.deepEqual([...OPTIONAL_HOOKS].sort(), ["authorizeActivityAccess", "tokensValidAfter"]);
  const hooks = createHttpHooks({ base: "http://127.0.0.1:1/h", secret: SECRET, optional: ["tokensValidAfter"] });
  assert.deepEqual(Object.keys(hooks).sort(), [...HOOKS, "tokensValidAfter"].sort());
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h", secret: SECRET, optional: ["nope"] }), /optional/);
  assert.throws(() => createHttpHooks({ base: "http://127.0.0.1:1/h", secret: SECRET, optional: "tokensValidAfter" }), /optional/);
  const { OPTIONAL_ARGS, OPTIONAL_RESULT } = require("../lib/httpHooks");
  assert.deepEqual(Object.keys(OPTIONAL_ARGS).sort(), [...OPTIONAL_HOOKS].sort());
  assert.deepEqual(Object.keys(OPTIONAL_RESULT).sort(), [...OPTIONAL_HOOKS].sort());
});

test("tokensValidAfter over HTTP: epoch seconds, an ISO time with a zone or nothing; a unit mistake fails closed", async () => {
  let answer;
  await withHost(() => ok(answer), async (base, seen) => {
    const hooks = createHttpHooks({ base, secret: SECRET, optional: ["tokensValidAfter"] });
    answer = 1_800_000_000;
    assert.equal(await hooks.tokensValidAfter("5"), 1_800_000_000);
    assert.deepEqual(seen[0].body, { userId: "5" });
    assert.equal(seen[0].path, "/internal/mcp-hooks/tokensValidAfter");
    answer = "2027-01-15T08:00:00Z";
    assert.equal(await hooks.tokensValidAfter("5"), "2027-01-15T08:00:00Z");
    for (const nothing of [null, false, []]) {
      answer = nothing;
      assert.equal(await hooks.tokensValidAfter("5"), null);
    }
    for (const bad of [1_800_000_000_000, 0, "2027-01-15 08:00:00", "soon", true, { at: 1 }]) {
      answer = bad;
      await assert.rejects(hooks.tokensValidAfter("5"), /hook tokensValidAfter failed: unexpected result/, JSON.stringify(bad));
    }
  });
});
