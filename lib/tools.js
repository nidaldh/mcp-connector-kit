"use strict";

/**
 * Helpers for a host project's tool list. A tool is
 *   { name, title, description, inputSchema (zod object), annotations, handler(args, ctx) }
 * and its handler should reach data only through ctx.api (a loopback call to
 * the host's own HTTP API with the user's token), never through a service or
 * the database: that is what keeps every route guard in force.
 */

const crypto = require("crypto");
const { z } = require("zod");
const { toolRedaction } = require("./activity");

/** Annotations for a tool that only reads. */
const READ = Object.freeze({ readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
/** Annotations for a tool that creates something. */
const CREATE = Object.freeze({ readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false });
/** Annotations for a tool that changes or removes something that exists. */
const UPDATE = Object.freeze({ readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false });

const NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * Builds one tool. `schema` is a plain object of zod fields; it becomes a
 * strict z.object, so an unknown argument is refused. Annotations default to
 * READ: a write tool must say so (CREATE / UPDATE), and the activity log
 * treats readOnlyHint === false as a write.
 *
 * `idempotency` (boolean) says whether the tool's calls get an automatic
 * idempotency key (see usesIdempotencyKey for the default). `redact` adds
 * activity-log redaction rules for this tool (lib/activity.js).
 */
function defineTool({ name, title, description, schema = {}, annotations = READ, handler, idempotency, redact }) {
  if (!NAME_RE.test(String(name))) throw new Error(`defineTool: bad tool name ${JSON.stringify(name)} (use snake_case)`);
  if (typeof handler !== "function") throw new Error(`defineTool(${name}): handler must be a function`);
  if (!description) throw new Error(`defineTool(${name}): description is required`);
  if (schema && Object.prototype.hasOwnProperty.call(schema, "reason")) {
    throw new Error(`defineTool(${name}): "reason" is added by the protocol; do not declare it`);
  }
  if (idempotency !== undefined && typeof idempotency !== "boolean") {
    throw new Error(`defineTool(${name}): idempotency must be true or false`);
  }
  const tool = { name, title: title || name, description, inputSchema: z.object(schema).strict(), annotations: { title: title || name, ...annotations }, handler };
  if (idempotency !== undefined) tool.idempotency = idempotency;
  if (redact !== undefined) {
    try {
      toolRedaction(redact);
    } catch (err) {
      throw new Error(`defineTool(${name}): ${err.message}`);
    }
    tool.redact = redact;
  }
  return tool;
}

/** Checks a whole tool list once at startup: unique names, valid shape. */
function validateTools(tools) {
  if (!Array.isArray(tools) || tools.length === 0) throw new Error("tools must be a non-empty array");
  const seen = new Set();
  for (const t of tools) {
    if (!t || typeof t.handler !== "function" || !t.inputSchema || typeof t.inputSchema.safeParse !== "function") {
      throw new Error(`tool ${t && t.name}: build it with defineTool()`);
    }
    if (seen.has(t.name)) throw new Error(`duplicate tool name: ${t.name}`);
    seen.add(t.name);
  }
  return tools;
}

/** Drops undefined, null and "" so they do not reach a query string. */
function clean(obj) {
  return Object.fromEntries(Object.entries(obj || {}).filter(([, v]) => v !== undefined && v !== null && v !== ""));
}

const KEY_HEX_CHARS = 48;
const KEY_PREFIX_RE = /^[A-Za-z0-9_-]{1,32}$/;
const KEY_SEPARATORS = Object.freeze(["-", "_", ".", ":"]);
const DEFAULT_IDEMPOTENCY_HEADER = "Idempotency-Key";
const HEADER_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
/** Header names the connector sets itself; ctx.api refuses them from a tool. */
const RESERVED_HEADERS = Object.freeze(["authorization", "proxy-authorization", "cookie", "host", "content-length", "transfer-encoding", "connection"]);

function keyDigest(canonical) {
  return crypto.createHash("sha256").update(canonical).digest("hex").slice(0, KEY_HEX_CHARS);
}

function checkSeparator(separator) {
  if (!KEY_SEPARATORS.includes(separator)) throw new Error(`idempotency separator must be one of ${KEY_SEPARATORS.map((x) => JSON.stringify(x)).join(", ")}`);
  return separator;
}

/**
 * A stable idempotency key from a user and the content of a create, so a
 * model that retries the same create (after a timeout, or by re-asking)
 * replays the first one instead of making it twice. It only helps if the
 * route itself honours the key. Two genuinely identical creates need some
 * field that differs (a note).
 *
 * Format: `<prefix><separator><48 lowercase hex>`. The separator is ":" here
 * for compatibility with keys made before 1.0.0; pass `{ separator: "-" }` for
 * a backend that only takes letters, digits, "-" and "_". A write tool's
 * automatic key (ctx.idempotencyKey) already uses "-".
 */
function idempotencyKey(prefix, userId, parts, opts) {
  const separator = opts && opts.separator !== undefined ? checkSeparator(opts.separator) : ":";
  const canonical = JSON.stringify([userId, ...parts.map((p) => (p === undefined ? null : p))]);
  return `${prefix}${separator}${keyDigest(canonical)}`;
}

/**
 * Validates createConnector's `idempotency` option once, at startup.
 * @param {object} [o]
 * @param {string|false} [o.header]  request header carrying the key, default "Idempotency-Key"; false sends none
 * @param {string} [o.prefix]        1-32 of [A-Za-z0-9_-], default "mcp"
 * @param {string} [o.separator]     one of - _ . :  default "-"
 */
function idempotencyConfig({ header = DEFAULT_IDEMPOTENCY_HEADER, prefix = "mcp", separator = "-" } = {}) {
  if (header !== false && (typeof header !== "string" || !HEADER_NAME_RE.test(header) || RESERVED_HEADERS.includes(header.toLowerCase()))) {
    throw new Error("idempotency header must be a header name (letters, digits, -) or false");
  }
  if (typeof prefix !== "string" || !KEY_PREFIX_RE.test(prefix)) throw new Error("idempotency prefix must be 1-32 characters of A-Z a-z 0-9 _ -");
  return { header, prefix, separator: checkSeparator(separator) };
}

/** JSON with object keys sorted at every depth, so two spellings of the same arguments hash alike. */
function canonicalJson(value) {
  return JSON.stringify(value, (_k, v) =>
    v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]])) : v,
  );
}

/**
 * The automatic key of one tool call: the user, the tool and its validated
 * arguments (never `reason`, which the model rewords on a retry). `n` is the
 * index of the write inside the call, so a handler that makes two writes
 * sends two keys, and the same two on a retry.
 * Format: `<prefix><separator><48 lowercase hex>`, at most 32 + 1 + 48 = 81
 * characters; with the defaults, `mcp-` + 48 hex = 52.
 */
function callIdempotencyKey({ prefix, separator }, { userId, tool, args }, n = 0) {
  const canonical = `${JSON.stringify(["call", String(userId), String(tool)])}${canonicalJson(args ?? {})}${n ? `#${n}` : ""}`;
  return `${prefix}${separator}${keyDigest(canonical)}`;
}

/**
 * Whether a tool's calls carry an automatic idempotency key. By default only
 * a write that is not already idempotent (CREATE): a key on an idempotent
 * update would make a backend that honours keys replay "set A" when the user
 * goes A, B and back to A. `idempotency: true | false` on the tool decides.
 */
function usesIdempotencyKey(tool) {
  if (!tool) return false;
  if (typeof tool.idempotency === "boolean") return tool.idempotency;
  const a = tool.annotations || {};
  return a.readOnlyHint === false && a.idempotentHint !== true;
}

module.exports = {
  READ,
  CREATE,
  UPDATE,
  defineTool,
  validateTools,
  clean,
  idempotencyKey,
  idempotencyConfig,
  callIdempotencyKey,
  usesIdempotencyKey,
  canonicalJson,
  KEY_SEPARATORS,
  RESERVED_HEADERS,
  DEFAULT_IDEMPOTENCY_HEADER,
};
