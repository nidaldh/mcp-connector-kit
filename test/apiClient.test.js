"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { makeApi } = require("../lib/apiClient");

function fakeFetch(status, body, seen = []) {
  return async (url, init) => {
    seen.push({ url: String(url), init });
    return { ok: status >= 200 && status < 300, status, text: async () => (body == null ? "" : JSON.stringify(body)) };
  };
}

test("forwards the user's token, query and JSON body to the loopback API", async () => {
  const seen = [];
  const api = makeApi("tok123", { fetchImpl: fakeFetch(200, { a: 1 }, seen), base: "http://127.0.0.1:3000" });
  const out = await api("POST", "/api/expenses", { query: { x: "1" }, body: { amount: 2 } });
  assert.deepEqual(out, { a: 1 });
  assert.equal(seen[0].url, "http://127.0.0.1:3000/api/expenses?x=1");
  assert.equal(seen[0].init.headers.Authorization, "Bearer tok123");
  assert.equal(seen[0].init.body, JSON.stringify({ amount: 2 }));
});

test("never lets a path escape the loopback origin", async () => {
  const seen = [];
  const api = makeApi("t", { fetchImpl: fakeFetch(200, {}, seen), base: "http://127.0.0.1:3000" });
  await api("GET", "/api/products/5");
  assert.ok(seen[0].url.startsWith("http://127.0.0.1:3000/"));
});

test("maps HTTP failures to readable tool messages", async () => {
  const cases = [
    [401, /reconnect/],
    [403, /Forbidden/],
    [404, /Not found/],
    [409, /Conflict/],
    [500, /error 500/],
  ];
  for (const [status, re] of cases) {
    const api = makeApi("t", { fetchImpl: fakeFetch(status, { error: "x", code: "NEEDS_VERIFICATION" }), base: "http://127.0.0.1:1" });
    await assert.rejects(api("GET", "/api/x"), (err) => re.test(err.toolMessage));
  }
});

test("a lost answer on a write warns not to retry", async () => {
  const api = makeApi("t", {
    fetchImpl: async () => {
      const e = new Error("timeout");
      e.name = "TimeoutError";
      throw e;
    },
    base: "http://127.0.0.1:1",
  });
  await assert.rejects(api("POST", "/api/expenses", { body: {} }), (err) => /do not retry/.test(err.toolMessage));
  await assert.rejects(api("GET", "/api/x"), (err) => /Try again/.test(err.toolMessage));
});

test("a tool can send its own headers, next to the ones the connector sets", async () => {
  const seen = [];
  const api = makeApi("tok123", { fetchImpl: fakeFetch(200, {}, seen), base: "http://127.0.0.1:3000" });
  await api("POST", "/api/x", { body: { a: 1 }, headers: { "Idempotency-Key": "k-1", "X-Trace": 7, "X-Skip": undefined } });
  const h = seen[0].init.headers;
  assert.equal(h["Idempotency-Key"], "k-1");
  assert.equal(h["X-Trace"], "7");
  assert.ok(!("X-Skip" in h));
  assert.equal(h.Authorization, "Bearer tok123");
  assert.equal(h["Content-Type"], "application/json");
});

test("a tool cannot set the auth header, a cookie or the host, in any letter case", async () => {
  const seen = [];
  const api = makeApi("tok123", { fetchImpl: fakeFetch(200, {}, seen), base: "http://127.0.0.1:3000" });
  for (const name of ["Authorization", "authorization", "AUTHORIZATION", "Proxy-Authorization", "Cookie", "Host", "Content-Length"]) {
    await assert.rejects(api("GET", "/api/x", { headers: { [name]: "Bearer other" } }), /set by the connector/, name);
  }
  assert.equal(seen.length, 0, "nothing was sent");
});

test("a malformed header is refused before anything is sent, so it never reads as a lost write", async () => {
  const seen = [];
  const api = makeApi("t", { fetchImpl: fakeFetch(200, {}, seen), base: "http://127.0.0.1:3000" });
  await assert.rejects(api("POST", "/api/x", { body: {}, headers: { "X-A": "line\r\nInjected: 1" } }), (err) => /bad header/.test(err.message) && !err.toolMessage);
  await assert.rejects(api("POST", "/api/x", { body: {}, headers: { "bad name": "v" } }), /bad header/);
  await assert.rejects(api("POST", "/api/x", { body: {}, headers: { "X-A": "عربي" } }), /bad header/);
  assert.equal(seen.length, 0);
});

test("the idempotency header goes on writes only, numbers each write, and yields to the tool's own", async () => {
  const seen = [];
  const api = makeApi("t", {
    fetchImpl: fakeFetch(200, {}, seen),
    base: "http://127.0.0.1:3000",
    idempotency: { header: "Idempotency-Key", key: (n) => `key-${n}` },
  });
  await api("GET", "/api/x");
  await api("POST", "/api/x", { body: {} });
  await api("PUT", "/api/x", { body: {} });
  await api("POST", "/api/x", { body: {}, headers: { "idempotency-key": "mine" } });
  await api("DELETE", "/api/x");
  const keys = seen.map((s) => Object.entries(s.init.headers).filter(([k]) => k.toLowerCase() === "idempotency-key").map(([, v]) => v));
  assert.deepEqual(keys, [[], ["key-0"], ["key-1"], ["mine"], ["key-3"]]);
});
