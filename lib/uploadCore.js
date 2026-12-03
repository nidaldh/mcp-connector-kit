"use strict";

/**
 * Upload links (README "رفع الصور"): the pure half. A link is a stateless
 * ticket, an AES-256-GCM sealed payload holding the user's token and the one
 * host route the file may go to, so no table is needed. uploadRouter.js is
 * the HTTP half. Pure apart from crypto: test/uploadCore.test.js runs it.
 *
 * A model can see an attached image but cannot pass its bytes to a tool, so
 * a tool hands out a link instead (ctx.uploadLink) and the bytes arrive on
 * their own road.
 */

const crypto = require("crypto");

const TICKET_PREFIX = "mcpu1.";
/** Any ticket, by shape. The activity log removes every match before it stores a row. */
const TICKET_RE = /mcpu1\.[A-Za-z0-9_-]{20,}/g;
const TICKET_HEADER = "X-MCP-Upload-Ticket";
const FILENAME_HEADER = "X-MCP-Upload-Filename";

/** The one place a supported type and its extension are listed. */
const IMAGE_TYPES = Object.freeze({ "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif" });
const DEFAULT_ACCEPT = Object.freeze(["image/jpeg", "image/png", "image/webp"]);

const DEFAULT_PATH = "/mcp-upload";
const DEFAULT_MAX_BYTES = 10 * 1024 * 1024;
const HARD_MAX_BYTES = 25 * 1024 * 1024;
const DEFAULT_TTL_SECONDS = 600;
const MIN_TTL_SECONDS = 30;
const MAX_TTL_SECONDS = 3600;
const MIN_SECRET_CHARS = 32;

const KEY_INFO = "mcp-connector-kit/upload-ticket/v1";
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MAX_TICKET_CHARS = 8192;
const METHODS = Object.freeze(["POST", "PUT"]);
const FIELD_RE = /^[A-Za-z0-9_.[\]-]{1,64}$/;
const MAX_FIELDS = 10;
const MAX_FIELD_VALUE_CHARS = 500;
const MAX_LABEL_CHARS = 200;
const MAX_NAME_CHARS = 80;
const KEY_HEX_CHARS = 48;

function intIn(value, min, max) {
  return Number.isInteger(value) && value >= min && value <= max;
}

/**
 * Validates createConnector's `uploads` option once, at startup. Absent
 * means the feature is off (null).
 * @param {object} [input]
 * @param {string} input.secret        32+ characters; the ticket key is derived from it
 * @param {string} [input.path]        where the host mounts connector.uploadRouter, default "/mcp-upload"
 * @param {number} [input.maxBytes]    default 10 MB, at most 25 MB (the file is held in memory once)
 * @param {number} [input.ttlSeconds]  default 600, 30 to 3600
 * @param {object} [input.texts]       page text overrides (uploadPage.TEXTS)
 */
function uploadsConfig(input) {
  if (input === undefined) return null;
  const fail = (what) => {
    throw new Error(`mcp-connector-kit: uploads${what}`);
  };
  if (!input || typeof input !== "object" || Array.isArray(input)) fail(" must be an object ({ secret })");
  const { secret, path = DEFAULT_PATH, maxBytes = DEFAULT_MAX_BYTES, ttlSeconds = DEFAULT_TTL_SECONDS, texts } = input;
  if (typeof secret !== "string" || secret.length < MIN_SECRET_CHARS) fail(`.secret must be a string of ${MIN_SECRET_CHARS}+ characters`);
  if (typeof path !== "string" || !/^\/[A-Za-z0-9/_.-]*[A-Za-z0-9_.-]$/.test(path)) fail('.path must start with "/" and not end with one');
  if (!intIn(maxBytes, 1, HARD_MAX_BYTES)) fail(`.maxBytes must be a whole number from 1 to ${HARD_MAX_BYTES}`);
  if (!intIn(ttlSeconds, MIN_TTL_SECONDS, MAX_TTL_SECONDS)) fail(`.ttlSeconds must be a whole number from ${MIN_TTL_SECONDS} to ${MAX_TTL_SECONDS}`);
  if (texts !== undefined && (!texts || typeof texts !== "object" || Array.isArray(texts))) fail(".texts must be an object");
  const key = Buffer.from(crypto.hkdfSync("sha256", secret, Buffer.alloc(0), KEY_INFO, 32));
  return { key, path, maxBytes, ttlSeconds, texts };
}

/** `mcpu1.` + base64url(iv | ciphertext | tag). */
function sealTicket(key, payload) {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const body = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
  return TICKET_PREFIX + Buffer.concat([iv, body, cipher.getAuthTag()]).toString("base64url");
}

/**
 * The payload of a ticket this key sealed that has not expired, else null.
 * Never throws: whatever arrives in the header is a refusal at worst.
 */
function openTicket(key, ticket, nowSeconds) {
  try {
    if (typeof ticket !== "string" || !ticket.startsWith(TICKET_PREFIX) || ticket.length > MAX_TICKET_CHARS) return null;
    const encoded = ticket.slice(TICKET_PREFIX.length);
    if (!/^[A-Za-z0-9_-]+$/.test(encoded)) return null;
    const raw = Buffer.from(encoded, "base64url");
    if (raw.length <= IV_BYTES + TAG_BYTES) return null;
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, raw.subarray(0, IV_BYTES));
    decipher.setAuthTag(raw.subarray(raw.length - TAG_BYTES));
    const text = Buffer.concat([decipher.update(raw.subarray(IV_BYTES, raw.length - TAG_BYTES)), decipher.final()]).toString("utf8");
    const payload = JSON.parse(text);
    if (!payload || typeof payload !== "object" || Array.isArray(payload) || payload.v !== 1) return null;
    if (!Number.isFinite(payload.exp) || payload.exp <= nowSeconds) return null;
    return payload;
  } catch {
    return null;
  }
}

/** The host URL a ticket's path points at, or null when it leaves the API origin. */
function hostUrl(path, apiBase) {
  try {
    const url = new URL(path, apiBase);
    return url.origin === new URL(apiBase).origin ? url : null;
  } catch {
    return null;
  }
}

/**
 * Builds ctx.uploadLink for one request. The returned function is
 * synchronous and makes no network call; a bad option is the tool author's
 * mistake and throws a plain Error.
 *
 * uploadLink({ path, method, query, field, fields, label, accept, maxBytes, ttlSeconds })
 *   → { id, url, expiresAt, direct: { url, method, ticketHeader, ticket } }
 * `url` is the page for the user; `direct` is for a client that can send the
 * bytes itself; `id` is not secret and ties the later upload row to this call.
 */
function makeUploadLink({ config, origin, apiBase, token, userId, now = Date.now }) {
  return function uploadLink(opts) {
    const fail = (what) => {
      throw new Error(`ctx.uploadLink: ${what}`);
    };
    if (!opts || typeof opts !== "object") fail("pass { path }");
    const { path, query, field = "file", fields = {}, label = null, accept = DEFAULT_ACCEPT, maxBytes = config.maxBytes, ttlSeconds = config.ttlSeconds } = opts;
    const method = String(opts.method === undefined ? "POST" : opts.method).toUpperCase();
    if (!METHODS.includes(method)) fail(`method must be one of ${METHODS.join(", ")}`);
    if (typeof path !== "string" || !path) fail("path is required");
    const url = hostUrl(path, apiBase);
    if (!url) fail("the path left the API origin");
    for (const [k, v] of Object.entries(query || {})) {
      if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
    }
    if (typeof field !== "string" || !FIELD_RE.test(field)) fail("field must be a form field name (letters, digits, _ . - [ ])");
    if (!fields || typeof fields !== "object" || Array.isArray(fields)) fail("fields must be an object of strings");
    const entries = Object.entries(fields);
    if (entries.length > MAX_FIELDS) fail(`at most ${MAX_FIELDS} fields`);
    for (const [k, v] of entries) {
      if (!FIELD_RE.test(k) || typeof v !== "string" || v.length > MAX_FIELD_VALUE_CHARS) fail(`field ${JSON.stringify(k)} must be a string of at most ${MAX_FIELD_VALUE_CHARS} characters`);
    }
    if (label !== null && (typeof label !== "string" || label.length > MAX_LABEL_CHARS)) fail(`label must be a string of at most ${MAX_LABEL_CHARS} characters`);
    if (!Array.isArray(accept) || accept.length === 0 || accept.some((m) => !Object.prototype.hasOwnProperty.call(IMAGE_TYPES, m))) {
      fail(`accept must be a non-empty list from ${Object.keys(IMAGE_TYPES).join(", ")}`);
    }
    if (!intIn(maxBytes, 1, config.maxBytes)) fail(`maxBytes must be a whole number from 1 to ${config.maxBytes} (the connector's limit)`);
    if (!intIn(ttlSeconds, MIN_TTL_SECONDS, config.ttlSeconds)) fail(`ttlSeconds must be a whole number from ${MIN_TTL_SECONDS} to ${config.ttlSeconds} (the connector's limit)`);

    const exp = Math.floor(now() / 1000) + ttlSeconds;
    const jti = crypto.randomBytes(16).toString("hex");
    const ticket = sealTicket(config.key, {
      v: 1,
      tok: token,
      uid: userId,
      method,
      path: url.pathname + url.search,
      field,
      fields: Object.fromEntries(entries),
      label,
      accept: [...new Set(accept)],
      max: maxBytes,
      exp,
      jti,
    });
    // The receiver refuses a longer ticket, so a link that could never be opened is refused here.
    if (ticket.length > MAX_TICKET_CHARS) fail(`the link is too long (${ticket.length} of ${MAX_TICKET_CHARS} characters): shorten fields, label or query`);
    return {
      id: jti,
      url: `${origin}${config.path}/#${ticket}`,
      expiresAt: new Date(exp * 1000).toISOString(),
      direct: { url: `${origin}${config.path}/file`, method: "POST", ticketHeader: TICKET_HEADER, ticket },
    };
  };
}

const startsWith = (buf, bytes, at = 0) => buf.length >= at + bytes.length && bytes.every((b, i) => buf[at + i] === b);
const ascii = (s) => [...s].map((c) => c.charCodeAt(0));
const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** The image type the bytes themselves say they are, or null. Never the name, never Content-Type. */
function detectImage(buf) {
  if (!Buffer.isBuffer(buf)) return null;
  if (startsWith(buf, [0xff, 0xd8, 0xff])) return "image/jpeg";
  if (startsWith(buf, PNG_SIG)) return "image/png";
  if (startsWith(buf, ascii("GIF87a")) || startsWith(buf, ascii("GIF89a"))) return "image/gif";
  if (startsWith(buf, ascii("RIFF")) && startsWith(buf, ascii("WEBP"), 8)) return "image/webp";
  return null;
}

/**
 * A file name safe to hand to any host: the sent name's base reduced to
 * [A-Za-z0-9_-], with the extension of the detected type. `raw` is the
 * percent-encoded header value.
 */
function safeFileName(raw, mime) {
  let name = "";
  try {
    name = typeof raw === "string" ? decodeURIComponent(raw) : "";
  } catch {
    name = "";
  }
  name = name.split(/[\\/]/).pop() || "";
  const dot = name.lastIndexOf(".");
  if (dot >= 0) name = name.slice(0, dot);
  name = name.replace(/[^A-Za-z0-9_-]/g, "").slice(0, MAX_NAME_CHARS);
  return `${name || "upload"}.${IMAGE_TYPES[mime]}`;
}

/**
 * The idempotency key of one upload: the link and the file. The same photo
 * sent twice is one key; another photo on the same link is another, so a
 * wrong pick can be corrected.
 */
function uploadIdempotencyKey({ prefix, separator }, jti, bytes) {
  const fileHash = crypto.createHash("sha256").update(bytes).digest("hex");
  const digest = crypto.createHash("sha256").update(`upload\n${jti}\n${fileHash}`).digest("hex").slice(0, KEY_HEX_CHARS);
  return `${prefix}${separator}${digest}`;
}

module.exports = {
  TICKET_PREFIX,
  TICKET_RE,
  TICKET_HEADER,
  FILENAME_HEADER,
  IMAGE_TYPES,
  DEFAULT_ACCEPT,
  DEFAULT_MAX_BYTES,
  HARD_MAX_BYTES,
  DEFAULT_TTL_SECONDS,
  MIN_TTL_SECONDS,
  MAX_TTL_SECONDS,
  MAX_TICKET_CHARS,
  uploadsConfig,
  sealTicket,
  openTicket,
  hostUrl,
  makeUploadLink,
  detectImage,
  safeFileName,
  uploadIdempotencyKey,
};
