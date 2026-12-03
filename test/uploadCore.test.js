"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const core = require("../lib/uploadCore");

const SECRET = "s".repeat(32);
const NOW = 1_800_000_000_000; // ms
const NOW_S = NOW / 1000;

const SAMPLES = {
  "image/jpeg": Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 0x4a, 0x46, 0x49, 0x46]),
  "image/png": Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d]),
  "image/gif": Buffer.from("GIF89a\x01\x00\x01\x00", "latin1"),
  "image/webp": Buffer.concat([Buffer.from("RIFF"), Buffer.from([0x24, 0, 0, 0]), Buffer.from("WEBPVP8 ")]),
};

function config(extra) {
  return core.uploadsConfig({ secret: SECRET, ...extra });
}

function linker(extra = {}, cfg = config()) {
  return core.makeUploadLink({ config: cfg, origin: "https://h.example", apiBase: "http://127.0.0.1:3000", token: "tok-abc", userId: 7, now: () => NOW, ...extra });
}

test("uploadsConfig: off when absent, defaults when on", () => {
  assert.equal(core.uploadsConfig(undefined), null);
  const c = config();
  assert.equal(c.path, "/mcp-upload");
  assert.equal(c.maxBytes, 10 * 1024 * 1024);
  assert.equal(c.ttlSeconds, 600);
  assert.equal(c.key.length, 32);
  assert.ok(!c.key.equals(Buffer.from(SECRET)), "the secret is never used raw");
});

test("uploadsConfig: refuses bad values at startup", () => {
  const bad = [
    { secret: "s".repeat(31) },
    { secret: 123 },
    { secret: SECRET, path: "x" },
    { secret: SECRET, path: "/x/" },
    { secret: SECRET, maxBytes: 0 },
    { secret: SECRET, maxBytes: core.HARD_MAX_BYTES + 1 },
    { secret: SECRET, maxBytes: 1.5 },
    { secret: SECRET, ttlSeconds: 3601 },
    { secret: SECRET, ttlSeconds: 29 },
    null,
    "yes",
  ];
  for (const input of bad) assert.throws(() => core.uploadsConfig(input), /mcp-connector-kit: uploads/, JSON.stringify(input));
});

test("ticket: round trip, shape, and the token is not readable in it", () => {
  const { key } = config();
  const payload = { v: 1, tok: "tok-abc", uid: 7, exp: NOW_S + 60, jti: "a".repeat(32) };
  const ticket = core.sealTicket(key, payload);
  assert.ok(ticket.startsWith("mcpu1."));
  assert.deepEqual(ticket.match(core.TICKET_RE), [ticket]);
  assert.ok(!ticket.includes("tok-abc"));
  assert.ok(!Buffer.from(ticket.slice(6), "base64url").toString("latin1").includes("tok-abc"));
  assert.deepEqual(core.openTicket(key, ticket, NOW_S), payload);
  assert.notEqual(core.sealTicket(key, payload), ticket, "a fresh iv every time");
});

test("ticket: tampered, foreign, expired, wrong version and garbage are all null", () => {
  const { key } = config();
  const good = core.sealTicket(key, { v: 1, tok: "t", exp: NOW_S + 60 });
  const i = 20;
  const flipped = good.slice(0, i) + (good[i] === "A" ? "B" : "A") + good.slice(i + 1);
  assert.equal(core.openTicket(key, flipped, NOW_S), null);
  assert.equal(core.openTicket(config({ secret: "x".repeat(32) }).key, good, NOW_S), null);
  assert.equal(core.openTicket(key, good, NOW_S + 60), null, "exp equal to now is expired");
  assert.equal(core.openTicket(key, core.sealTicket(key, { v: 2, tok: "t", exp: NOW_S + 60 }), NOW_S), null);
  assert.equal(core.openTicket(key, core.sealTicket(key, { v: 1, tok: "t" }), NOW_S), null, "no exp");
  assert.equal(core.openTicket(key, core.sealTicket(key, [1]), NOW_S), null);
  for (const junk of ["", "mcpu1.", "mcpu1.!!!", "mcpu1." + "A".repeat(8000), "abc", undefined, null, 5, {}, good.slice(6)]) {
    assert.equal(core.openTicket(key, junk, NOW_S), null, String(junk).slice(0, 20));
  }
});

test("uploadLink: defaults and the returned shape", () => {
  const cfg = config();
  const link = linker()({ path: "/api/x/5/receipt", query: { kind: "a", skip: null } });
  assert.match(link.id, /^[0-9a-f]{32}$/);
  assert.equal(link.url, `https://h.example/mcp-upload/#${link.direct.ticket}`);
  assert.deepEqual({ ...link.direct, ticket: null }, { url: "https://h.example/mcp-upload/file", method: "POST", ticketHeader: "X-MCP-Upload-Ticket", ticket: null });
  assert.equal(link.expiresAt, new Date(NOW + 600_000).toISOString());
  const p = core.openTicket(cfg.key, link.direct.ticket, NOW_S);
  assert.deepEqual(p, {
    v: 1,
    tok: "tok-abc",
    uid: 7,
    method: "POST",
    path: "/api/x/5/receipt?kind=a",
    field: "file",
    fields: {},
    label: null,
    accept: ["image/jpeg", "image/png", "image/webp"],
    max: 10 * 1024 * 1024,
    exp: NOW_S + 600,
    jti: link.id,
  });
});

test("uploadLink: options can only narrow the connector's limits", () => {
  const cfg = config({ maxBytes: 1000, ttlSeconds: 120 });
  const mk = linker({}, cfg);
  const p = core.openTicket(cfg.key, mk({ path: "/a", method: "put", maxBytes: 500, ttlSeconds: 60, field: "photo", fields: { kind: "receipt" }, label: "Receipt", accept: ["image/gif"] }).direct.ticket, NOW_S);
  assert.equal(p.method, "PUT");
  assert.equal(p.max, 500);
  assert.equal(p.exp, NOW_S + 60);
  assert.equal(p.field, "photo");
  assert.deepEqual(p.fields, { kind: "receipt" });
  assert.equal(p.label, "Receipt");
  assert.deepEqual(p.accept, ["image/gif"]);
  assert.throws(() => mk({ path: "/a", maxBytes: 1001 }), /ctx\.uploadLink: maxBytes/);
  assert.throws(() => mk({ path: "/a", ttlSeconds: 121 }), /ctx\.uploadLink: ttlSeconds/);
});

test("uploadLink: refuses what a tool author got wrong", () => {
  const mk = linker();
  const bad = [
    undefined,
    {},
    { path: "" },
    { path: "/a", method: "DELETE" },
    { path: "/a", method: "GET" },
    { path: "http://evil.example/x" },
    { path: "//evil.example/x" },
    { path: "/a", accept: [] },
    { path: "/a", accept: ["application/pdf"] },
    { path: "/a", accept: "image/png" },
    { path: "/a", fields: Object.fromEntries(Array.from({ length: 11 }, (_, i) => [`k${i}`, "v"])) },
    { path: "/a", fields: { n: 5 } },
    { path: "/a", fields: { n: "x".repeat(501) } },
    { path: "/a", fields: ["x"] },
    { path: "/a", label: "x".repeat(201) },
    { path: "/a", label: 5 },
    { path: "/a", field: "" },
    { path: "/a", field: 'a"b' },
    { path: "/a", maxBytes: 0 },
    { path: "/a", ttlSeconds: 5 },
  ];
  for (const opts of bad) assert.throws(() => mk(opts), /^Error: ctx\.uploadLink:/, JSON.stringify(opts));
});

test("detectImage reads magic bytes only", () => {
  for (const [mime, bytes] of Object.entries(SAMPLES)) assert.equal(core.detectImage(bytes), mime);
  assert.equal(core.detectImage(Buffer.from("hello.png")), null);
  assert.equal(core.detectImage(Buffer.alloc(0)), null);
  assert.equal(core.detectImage(Buffer.from([0xff, 0xd8, 0xff])), "image/jpeg");
  assert.equal(core.detectImage(Buffer.from([0xff, 0xd8])), null);
  assert.equal(core.detectImage(Buffer.from("RIFF\x24\x00\x00\x00WAVEfmt ", "latin1")), null);
  assert.equal(core.detectImage(Buffer.from("RIFF\x24\x00\x00\x00WEB", "latin1")), null);
  assert.equal(core.detectImage("not a buffer"), null);
  assert.equal(core.detectImage(undefined), null);
});

test("safeFileName keeps a harmless base and the detected extension", () => {
  assert.equal(core.safeFileName("photo.HEIC", "image/jpeg"), "photo.jpg");
  assert.equal(core.safeFileName(encodeURIComponent("فاتورة.png"), "image/png"), "upload.png");
  assert.equal(core.safeFileName("..%2F..%2Fetc%2Fpasswd", "image/jpeg"), "passwd.jpg");
  assert.equal(core.safeFileName("C%3A%5Cdir%5Cmy%20pic.final.png", "image/webp"), "mypicfinal.webp");
  assert.equal(core.safeFileName("%E0%A4%A", "image/jpeg"), "upload.jpg");
  assert.equal(core.safeFileName(undefined, "image/jpeg"), "upload.jpg");
  assert.equal(core.safeFileName(".png", "image/png"), "upload.png");
  assert.equal(core.safeFileName("a".repeat(300) + ".png", "image/gif"), "a".repeat(80) + ".gif");
});

test("uploadIdempotencyKey: one key per link and file", () => {
  const cfg = { prefix: "mcp", separator: "-" };
  const a = crypto.randomBytes(40);
  const b = crypto.randomBytes(40);
  const k = core.uploadIdempotencyKey(cfg, "j1", a);
  assert.match(k, /^mcp-[0-9a-f]{48}$/);
  assert.equal(core.uploadIdempotencyKey(cfg, "j1", Buffer.from(a)), k);
  assert.notEqual(core.uploadIdempotencyKey(cfg, "j1", b), k);
  assert.notEqual(core.uploadIdempotencyKey(cfg, "j2", a), k);
  assert.match(core.uploadIdempotencyKey({ prefix: "x", separator: "_" }, "j1", a), /^x_[0-9a-f]{48}$/);
});

test("uploadLink: a link too long to ever be opened is refused when it is made, not when it is used", () => {
  const cfg = config();
  const mk = linker({}, cfg);
  const arabic = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`k${i}`, "ص".repeat(500)]));
  assert.throws(() => mk({ path: "/a", fields: arabic, label: "ص".repeat(200) }), /^Error: ctx\.uploadLink: .*too long/);
  assert.throws(() => mk({ path: "/a", query: { q: "x".repeat(9000) } }), /too long/);
  assert.throws(() => linker({ token: "t".repeat(6000) }, cfg)({ path: "/a" }), /too long/);
  // Whatever is handed out can be opened.
  const ok = mk({ path: "/a", fields: { note: "ص".repeat(500) }, label: "ص".repeat(200) });
  assert.ok(ok.direct.ticket.length <= core.MAX_TICKET_CHARS);
  assert.ok(core.openTicket(cfg.key, ok.direct.ticket, NOW_S));
});
