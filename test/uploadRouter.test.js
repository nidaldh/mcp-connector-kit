"use strict";

// The upload page and receiver, over real HTTP, with the host behind an
// injected fetch. No database.

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const express = require("express");
const core = require("../lib/uploadCore");
const { createUploadRouter } = require("../lib/uploadRouter");
const { idempotencyConfig } = require("../lib/tools");
const { memoryRateLimit } = require("../lib/rateLimit");

const API = "http://127.0.0.1:3999";
const TOKEN = "tok-abc-SECRET-SESSION";
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from("fake-png-body-1")]);
const PNG2 = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from("fake-png-body-2")]);
const GIF = Buffer.from("GIF89a\x01\x00\x01\x00", "latin1");
const quiet = { log() {}, error() {} };

function hostFetch(status = 200, body = { id: 99, secret_field: "HOST-BODY" }, seen = []) {
  const f = async (url, init) => {
    seen.push({ url: String(url), init });
    const text = body === null ? "" : typeof body === "string" ? body : JSON.stringify(body);
    return { ok: status >= 200 && status < 300, status, text: async () => text };
  };
  f.seen = seen;
  return f;
}

async function withRouter(opts, fn) {
  const config = core.uploadsConfig({ secret: "k".repeat(40), ...(opts.uploads || {}) });
  const uploads = [];
  const fetchImpl = opts.fetchImpl || hostFetch();
  const router = createUploadRouter({
    config,
    apiBase: API,
    idempotency: idempotencyConfig(opts.idempotency),
    page: opts.page || { appName: "Demo" },
    rateLimit: opts.rateLimit || memoryRateLimit,
    fetchImpl,
    onUpload: opts.onUpload || ((u) => uploads.push(u)),
    logger: quiet,
  });
  const app = express();
  app.use("/mcp-upload", router);
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const link = (o = {}) => core.makeUploadLink({ config, origin, apiBase: API, token: TOKEN, userId: 7 })({ path: "/api/expenses/5/receipt", ...o });
  const send = (ticket, body, headers = {}) =>
    fetch(`${origin}/mcp-upload/file`, { method: "POST", body, headers: { ...(ticket === null ? {} : { "X-MCP-Upload-Ticket": ticket }), ...headers } });
  try {
    await fn({ origin, link, send, uploads, seen: fetchImpl.seen, config });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function answer(res) {
  const text = await res.text();
  return { status: res.status, text, json: text ? JSON.parse(text) : null, headers: res.headers };
}

test("the page is static, locked down and carries no ticket", async () => {
  await withRouter({ page: { appName: "Demo <b>", locale: "ar" } }, async ({ origin }) => {
    const res = await fetch(`${origin}/mcp-upload/`);
    const html = await res.text();
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type"), /text\/html/);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(res.headers.get("referrer-policy"), "no-referrer");
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    const csp = res.headers.get("content-security-policy");
    for (const part of ["default-src 'none'", "connect-src 'self'", "img-src blob:", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"]) assert.ok(csp.includes(part), part);
    const nonce = /script-src 'nonce-([A-Za-z0-9_-]{16,})'/.exec(csp)[1];
    assert.ok(html.includes(`<script nonce="${nonce}">`));
    assert.ok(!csp.includes("script-src 'unsafe-inline'"));
    assert.ok(html.includes('dir="rtl"'));
    assert.ok(!html.includes("mcpu1."));
    assert.ok(!html.includes("Demo <b>"), "the app name is escaped");
    const again = await fetch(`${origin}/mcp-upload/`);
    assert.notEqual(/nonce-([A-Za-z0-9_-]+)/.exec(again.headers.get("content-security-policy"))[1], nonce);
    await again.text();
  });
});

test("the page's texts can be overridden and default to English", async () => {
  await withRouter({ page: { appName: "Demo", texts: { send: "Ship it", limits: "Max {mb} MB", heading: "Plain <i>" } } }, async ({ origin }) => {
    const html = await (await fetch(`${origin}/mcp-upload/`)).text();
    assert.ok(html.includes('dir="ltr"'));
    assert.ok(html.includes("Ship it"));
    assert.ok(html.includes("Max {mb} MB"), "a text may be a plain string");
    assert.ok(html.includes("<h1>Plain &lt;i&gt;</h1>"));
  });
});

test("info describes a good link and refuses every bad one the same way", async () => {
  await withRouter({}, async ({ origin, link, config, uploads }) => {
    const l = link({ label: "Receipt 5" });
    const info = (ticket) => fetch(`${origin}/mcp-upload/info`, { method: "POST", headers: ticket === null ? {} : { "X-MCP-Upload-Ticket": ticket } }).then(answer);
    const ok = await info(l.direct.ticket);
    assert.equal(ok.status, 200);
    assert.deepEqual(ok.json, { label: "Receipt 5", accept: ["image/jpeg", "image/png", "image/webp"], maxBytes: 10 * 1024 * 1024, expiresAt: l.expiresAt });
    assert.equal(ok.headers.get("cache-control"), "no-store");
    const expired = core.sealTicket(config.key, { v: 1, tok: TOKEN, uid: 7, method: "POST", path: "/a", field: "file", fields: {}, label: null, accept: ["image/png"], max: 10, exp: 1, jti: "x" });
    for (const bad of [null, "", "garbage", "mcpu1.", "mcpu1." + "A".repeat(7000), l.direct.ticket.slice(0, -4) + "AAAA", expired]) {
      const r = await info(bad);
      assert.equal(r.status, 401, String(bad).slice(0, 12));
      assert.deepEqual(r.json, { error: "invalid_or_expired_link" });
    }
    assert.equal(uploads.length, 0);
  });
});

test("a good upload reaches the host route as the user, as multipart, with the sniffed type", async () => {
  await withRouter({}, async ({ link, send, seen, uploads }) => {
    const l = link({ label: "Receipt", fields: { kind: "receipt" }, query: { v: 2 } });
    const r = await answer(await send(l.direct.ticket, PNG, { "X-MCP-Upload-Filename": "receipt.png", "Content-Type": "image/png" }));
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { ok: true });
    assert.equal(seen.length, 1);
    const { url, init } = seen[0];
    assert.equal(url, `${API}/api/expenses/5/receipt?v=2`);
    assert.equal(init.method, "POST");
    assert.equal(init.headers.Authorization, `Bearer ${TOKEN}`);
    assert.equal(init.headers.Accept, "application/json");
    assert.match(init.headers["Idempotency-Key"], /^mcp-[0-9a-f]{48}$/);
    assert.ok(!Object.keys(init.headers).some((h) => h.toLowerCase() === "content-type"), "fetch sets the multipart boundary");
    assert.ok(init.body instanceof FormData);
    assert.equal(init.body.get("kind"), "receipt");
    const file = init.body.get("file");
    assert.equal(file.type, "image/png");
    assert.equal(file.name, "receipt.png");
    assert.deepEqual(Buffer.from(await file.arrayBuffer()), PNG);
    assert.ok(init.signal instanceof AbortSignal);
    assert.equal(uploads.length, 1);
    const { durationMs, ip, ...row } = uploads[0];
    assert.deepEqual(row, { userId: 7, linkId: l.id, method: "POST", path: "/api/expenses/5/receipt?v=2", mime: "image/png", bytes: PNG.length, label: "Receipt", outcome: "ok", code: undefined, status: 200, detail: undefined });
    assert.ok(Number.isFinite(durationMs));
    assert.ok(ip);
  });
});

test("the method and field of the link are used; PUT and a custom field", async () => {
  await withRouter({}, async ({ link, send, seen }) => {
    await (await send(link({ method: "PUT", field: "photo" }).direct.ticket, PNG)).text();
    assert.equal(seen[0].init.method, "PUT");
    assert.equal(seen[0].init.body.get("photo").name, "upload.png");
    assert.equal(seen[0].init.body.get("file"), null);
  });
});

test("the same photo is one idempotency key, another photo on the same link is another", async () => {
  await withRouter({}, async ({ link, send, seen }) => {
    const t = link().direct.ticket;
    for (const body of [PNG, PNG, PNG2]) await (await send(t, body)).text();
    await (await send(link().direct.ticket, PNG)).text();
    const keys = seen.map((s) => s.init.headers["Idempotency-Key"]);
    assert.equal(keys[0], keys[1]);
    assert.notEqual(keys[0], keys[2]);
    assert.notEqual(keys[0], keys[3]);
  });
});

test("the connector's idempotency settings are honoured, header: false included", async () => {
  await withRouter({ idempotency: { header: "X-Idem", prefix: "atad", separator: "_" } }, async ({ link, send, seen }) => {
    await (await send(link().direct.ticket, PNG)).text();
    assert.match(seen[0].init.headers["X-Idem"], /^atad_[0-9a-f]{48}$/);
  });
  await withRouter({ idempotency: { header: false } }, async ({ link, send, seen }) => {
    await (await send(link().direct.ticket, PNG)).text();
    assert.deepEqual(Object.keys(seen[0].init.headers).sort(), ["Accept", "Authorization"]);
  });
});

test("the type comes from the bytes: a lying Content-Type and name are corrected, a non-image is refused", async () => {
  await withRouter({}, async ({ link, send, seen, uploads }) => {
    const ok = await answer(await send(link().direct.ticket, PNG, { "Content-Type": "image/jpeg", "X-MCP-Upload-Filename": "x.jpg" }));
    assert.equal(ok.status, 200);
    assert.equal(seen[0].init.body.get("file").type, "image/png");
    assert.equal(seen[0].init.body.get("file").name, "x.png");

    const text = await answer(await send(link().direct.ticket, Buffer.from("<script>alert(1)</script>"), { "Content-Type": "image/png", "X-MCP-Upload-Filename": "a.png" }));
    assert.equal(text.status, 415);
    assert.deepEqual(text.json, { error: "unsupported_type" });
    const gif = await answer(await send(link().direct.ticket, GIF));
    assert.equal(gif.status, 415, "GIF only when the link asks for it");
    assert.equal(seen.length, 1, "nothing refused was forwarded");
    assert.deepEqual(uploads.slice(1).map((u) => [u.outcome, u.code, u.mime, u.bytes]), [["error", "unsupported_type", undefined, 25], ["error", "unsupported_type", "image/gif", GIF.length]]);

    const asked = await answer(await send(link({ accept: ["image/gif"] }).direct.ticket, GIF));
    assert.equal(asked.status, 200);
  });
});

test("a body over the link's limit is 413 and recorded, with or without Content-Length", async () => {
  await withRouter({}, async ({ origin, link, send, seen, uploads }) => {
    const big = Buffer.concat([PNG, Buffer.alloc(200)]);
    const sized = await answer(await send(link({ maxBytes: 100 }).direct.ticket, big));
    assert.equal(sized.status, 413);
    assert.deepEqual(sized.json, { error: "too_large" });

    const chunked = await new Promise((resolve, reject) => {
      const u = new URL(`${origin}/mcp-upload/file`);
      const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method: "POST", headers: { "X-MCP-Upload-Ticket": link({ maxBytes: 100 }).direct.ticket, "Transfer-Encoding": "chunked" } }, (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () => resolve({ status: res.statusCode, text }));
      });
      req.on("error", reject);
      req.write(big.subarray(0, 60));
      req.end(big.subarray(60));
    });
    assert.equal(chunked.status, 413);
    assert.deepEqual(JSON.parse(chunked.text), { error: "too_large" });

    const exact = await answer(await send(link({ maxBytes: PNG.length }).direct.ticket, PNG));
    assert.equal(exact.status, 200, "exactly the limit is allowed");
    assert.equal(seen.length, 1);
    assert.deepEqual(uploads.map((u) => [u.outcome, u.code]), [["error", "too_large"], ["error", "too_large"], ["ok", undefined]]);
  });
});

test("an empty body is 400", async () => {
  await withRouter({}, async ({ link, send, seen, uploads }) => {
    const r = await answer(await send(link().direct.ticket, undefined));
    assert.equal(r.status, 400);
    assert.deepEqual(r.json, { error: "empty" });
    assert.equal(seen.length, 0);
    assert.deepEqual([uploads[0].outcome, uploads[0].code], ["error", "empty"]);
  });
});

test("a refused ticket uploads nothing and records nothing", async () => {
  await withRouter({}, async ({ send, seen, uploads, config }) => {
    const escaped = core.sealTicket(config.key, { v: 1, tok: TOKEN, uid: 7, method: "POST", path: "//evil.example/steal", field: "file", fields: {}, label: null, accept: ["image/png"], max: 1000, exp: Math.floor(Date.now() / 1000) + 60, jti: "x" });
    const absolute = core.sealTicket(config.key, { v: 1, tok: TOKEN, uid: 7, method: "POST", path: "http://evil.example/steal", field: "file", fields: {}, label: null, accept: ["image/png"], max: 1000, exp: Math.floor(Date.now() / 1000) + 60, jti: "x" });
    const badMethod = core.sealTicket(config.key, { v: 1, tok: TOKEN, uid: 7, method: "DELETE", path: "/a", field: "file", fields: {}, label: null, accept: ["image/png"], max: 1000, exp: Math.floor(Date.now() / 1000) + 60, jti: "x" });
    for (const t of [null, "nope", "mcpu1." + "B".repeat(7000), escaped, absolute, badMethod]) {
      const r = await answer(await send(t, PNG));
      assert.equal(r.status, 401, String(t).slice(0, 10));
      assert.deepEqual(r.json, { error: "invalid_or_expired_link" });
    }
    assert.equal(seen.length, 0);
    assert.equal(uploads.length, 0);
  });
});

test("host failures become codes; nothing of the host's body or the token reaches the browser", async () => {
  const cases = [
    [401, { error: "SECRET-DETAIL" }, 401, "link_expired"],
    [403, { error: "SECRET-DETAIL" }, 403, "forbidden"],
    [404, { error: "SECRET-DETAIL" }, 404, "not_found"],
    [409, { error: "SECRET-DETAIL", code: "DUP" }, 409, "conflict"],
    [422, { error: "SECRET-DETAIL" }, 502, "host_error"],
    [500, "<html>boom SECRET-DETAIL</html>", 502, "host_error"],
    [500, null, 502, "host_error"],
    [302, null, 502, "host_error"],
  ];
  for (const [hostStatus, hostBody, status, code] of cases) {
    await withRouter({ fetchImpl: hostFetch(hostStatus, hostBody) }, async ({ link, send, uploads }) => {
      const res = await send(link().direct.ticket, PNG);
      const r = await answer(res);
      assert.equal(r.status, status, `host ${hostStatus}`);
      assert.deepEqual(r.json, { error: code });
      const everything = r.text + JSON.stringify([...res.headers]);
      assert.ok(!everything.includes("SECRET-DETAIL"));
      assert.ok(!everything.includes(TOKEN));
      assert.equal(uploads.length, 1);
      assert.deepEqual([uploads[0].outcome, uploads[0].code, uploads[0].status], ["error", code, hostStatus]);
      assert.equal(uploads[0].detail, hostBody && typeof hostBody === "object" ? "SECRET-DETAIL" : undefined);
    });
  }
});

test("a successful host body is not passed on either", async () => {
  await withRouter({}, async ({ link, send }) => {
    const res = await send(link().direct.ticket, PNG);
    const text = await res.text();
    assert.ok(!text.includes("HOST-BODY"));
    assert.ok(!(text + JSON.stringify([...res.headers])).includes(TOKEN));
  });
});

test("a host that does not answer is 504 no_answer", async () => {
  const fetchImpl = async () => {
    throw Object.assign(new Error(`connect ECONNREFUSED ${TOKEN}`), { name: "TypeError" });
  };
  fetchImpl.seen = [];
  await withRouter({ fetchImpl }, async ({ link, send, uploads }) => {
    const r = await answer(await send(link().direct.ticket, PNG));
    assert.equal(r.status, 504);
    assert.deepEqual(r.json, { error: "no_answer" });
    assert.deepEqual([uploads[0].outcome, uploads[0].code, uploads[0].detail], ["error", "no_answer", "TypeError"]);
  });
});

test("odd file names never fail an upload", async () => {
  await withRouter({}, async ({ link, send, seen }) => {
    const names = ["%E0%A4%A", encodeURIComponent("فاتورة الشهر.png"), "..%2F..%2Fetc%2Fpasswd", "a".repeat(2000)];
    for (const name of names) assert.equal((await answer(await send(link().direct.ticket, PNG, { "X-MCP-Upload-Filename": name }))).status, 200, name.slice(0, 20));
    assert.deepEqual(seen.map((s) => s.init.body.get("file").name), ["upload.png", "upload.png", "passwd.png", "a".repeat(80) + ".png"]);
  });
});

test("a failing activity recorder never changes the answer", async () => {
  for (const onUpload of [() => { throw new Error("db down"); }, async () => { throw new Error("db down"); }]) {
    await withRouter({ onUpload }, async ({ link, send }) => {
      assert.equal((await answer(await send(link().direct.ticket, PNG))).status, 200);
      assert.equal((await answer(await send(link().direct.ticket, Buffer.from("no")))).status, 415);
    });
  }
});

test("the receiver is rate limited per IP", async () => {
  const rateLimit = () => memoryRateLimit({ windowMs: 60_000, max: 2 });
  await withRouter({ rateLimit }, async ({ link, send }) => {
    const statuses = [];
    for (let i = 0; i < 3; i++) statuses.push((await answer(await send(link().direct.ticket, PNG))).status);
    assert.deepEqual(statuses, [200, 200, 429]);
  });
});

test("other methods on the receiver are not served", async () => {
  await withRouter({}, async ({ origin, seen }) => {
    const res = await fetch(`${origin}/mcp-upload/file`);
    await res.text();
    assert.equal(res.status, 404);
    assert.equal(seen.length, 0);
  });
});

test("a host body parser that ran first does not lift the link's limit", async () => {
  const config = core.uploadsConfig({ secret: "k".repeat(40) });
  const fetchImpl = hostFetch();
  const uploads = [];
  const app = express();
  app.use(express.raw({ type: () => true, limit: "1mb" }));
  app.use("/mcp-upload", createUploadRouter({ config, apiBase: API, idempotency: idempotencyConfig(), rateLimit: memoryRateLimit, fetchImpl, onUpload: (u) => uploads.push(u), logger: quiet }));
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const link = core.makeUploadLink({ config, origin, apiBase: API, token: TOKEN, userId: 7 })({ path: "/a", maxBytes: 100 });
    const send = (body) => fetch(link.direct.url, { method: "POST", body, headers: { "X-MCP-Upload-Ticket": link.direct.ticket } });
    const big = await answer(await send(Buffer.concat([PNG, Buffer.alloc(200)])));
    assert.equal(big.status, 413);
    assert.deepEqual(big.json, { error: "too_large" });
    assert.equal(fetchImpl.seen.length, 0);
    assert.deepEqual([uploads[0].outcome, uploads[0].code], ["error", "too_large"]);
    assert.equal((await answer(await send(PNG))).status, 200, "a body within the limit still goes through");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("the page without its trailing slash redirects to the one its relative calls need", async () => {
  await withRouter({}, async ({ origin, seen }) => {
    const res = await fetch(`${origin}/mcp-upload?x=1`, { redirect: "manual" });
    await res.text();
    assert.equal(res.status, 308);
    assert.equal(res.headers.get("location"), "/mcp-upload/");
    assert.equal(seen.length, 0);
  });
});
