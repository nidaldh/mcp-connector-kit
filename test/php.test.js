"use strict";

// The PHP side of the HTTP-hook contract, for real: examples/php/McpHooks.php
// served by `php -S` (test/fixtures/php-host.php), called through
// createHttpHooks. Skipped when php is not on PATH.

const test = require("node:test");
const assert = require("node:assert/strict");
const net = require("node:net");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const { createHttpHooks } = require("..");

const hasPhp = spawnSync("php", ["-v"]).status === 0;
const SECRET = "p".repeat(40);

function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

async function withPhpHost(fn) {
  const port = await freePort();
  const php = spawn("php", ["-S", `127.0.0.1:${port}`, path.join(__dirname, "fixtures", "php-host.php")], {
    env: { ...process.env, MCP_HOOK_SECRET: SECRET },
    stdio: "ignore",
  });
  try {
    const base = `http://127.0.0.1:${port}/internal/mcp-hooks`;
    for (let i = 0; i < 50; i++) {
      try {
        await fetch(base, { method: "GET" });
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    await fn(base);
  } finally {
    php.kill();
  }
}

test("McpHooks.php speaks the contract createHttpHooks expects", { skip: !hasPhp && "php not on PATH" }, async () => {
  await withPhpHost(async (base) => {
    const hooks = createHttpHooks({ base, secret: SECRET });
    const req = { get: (h) => (h === "user-agent" ? "UA/1" : undefined) };

    // The store passes ids as strings (oauth_* columns are varchar), so the test does too.
    assert.deepEqual(await hooks.createSession("5", { label: "MCP: Claude", ip: "1.2.3.4" }), { sessionId: "s-5", token: "tok-5-MCP: Claude" });
    assert.deepEqual(await hooks.verifyToken("good"), { user: { id: 5, name: "سارة", roles: [] }, sessionId: 9 });
    assert.equal(await hooks.verifyToken("bad"), null);
    assert.equal(await hooks.verifyToken("false"), null);
    assert.equal(await hooks.deleteSession("s-5"), null);
    assert.equal(await hooks.isUserActive("5"), true);
    assert.equal(await hooks.isUserActive("6"), false);
    assert.equal(await hooks.findSessionIdByToken("good"), 9);
    assert.equal(await hooks.findSessionIdByToken("other"), null);
    assert.deepEqual(await hooks.checkLogin({ action: "password", fields: { identifier: "a", password: "pw" }, ip: "1.2.3.4", req }), { userId: 5 });
    assert.deepEqual(await hooks.checkLogin({ action: "password", fields: { identifier: "a", password: "no" }, req }), { error: "bad login", values: { identifier: "a" } });
    assert.deepEqual(await hooks.checkLogin({ action: "send_otp", fields: {}, req }), { step: "otp", notice: "sent to UA/1", values: {} });
  });
});

test("McpHooks.php refuses a wrong secret and an unknown hook", { skip: !hasPhp && "php not on PATH" }, async () => {
  await withPhpHost(async (base) => {
    const right = createHttpHooks({ base, secret: SECRET });
    await assert.rejects(right.verifyToken("latin1"), /HTTP 500/, "an unencodable result is a clean 500");
    const wrong = createHttpHooks({ base, secret: "x".repeat(40) });
    await assert.rejects(wrong.verifyToken("good"), /HTTP 403/);
    const res = await fetch(`${base}/dropTables`, { method: "POST", headers: { "X-MCP-Hook-Secret": SECRET }, body: "{}" });
    assert.equal(res.status, 404);
    const get = await fetch(`${base}/verifyToken`, { headers: { "X-MCP-Hook-Secret": SECRET } });
    assert.equal(get.status, 405);
  });
});

test("McpHooks.php serves the optional hooks a host implements", { skip: !hasPhp && "php not on PATH" }, async () => {
  await withPhpHost(async (base) => {
    const hooks = createHttpHooks({ base, secret: SECRET, optional: ["tokensValidAfter", "authorizeActivityAccess"] });
    // PHP's getTimestamp() is epoch seconds; "no cut-off" comes back as null.
    assert.equal(await hooks.tokensValidAfter("5"), 1800000000);
    assert.equal(await hooks.tokensValidAfter("6"), null);
    await assert.rejects(hooks.tokensValidAfter("ms"), /unexpected result/, "milliseconds are refused");

    const req = (token) => ({ headers: token ? { authorization: `Bearer ${token}` } : {}, ip: "1.2.3.4", get: (h) => (h === "user-agent" ? "UA/1" : undefined) });
    assert.deepEqual(await hooks.authorizeActivityAccess(req("admin")), { scope: "all" });
    assert.deepEqual(await hooks.authorizeActivityAccess(req("clerk")), { scope: "own", userId: 7 });
    assert.equal(await hooks.authorizeActivityAccess(req("stranger")), null);
    assert.equal(await hooks.authorizeActivityAccess(req(null)), null);
  });
});
