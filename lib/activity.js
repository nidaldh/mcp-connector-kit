"use strict";

/**
 * Connector activity log: pure rules (no DB, no HTTP), so activity.test.js
 * runs them directly. activityStore.js writes and reads the rows.
 *
 * One row per thing that happened through the connector, tied to the back
 * office user who did it:
 *   - event 'connect'   — a user signed in on /oauth/authorize and a client
 *                         (Claude, ChatGPT, …) received a code for them.
 *   - event 'tool_call' — every tools/call, reads and writes, whatever the
 *                         outcome (a Forbidden or a bad argument is logged too),
 *                         with the `reason` the model gave: what the user asked,
 *                         in the model's words (see protocol.REASON_FIELD).
 *
 * Generic on purpose: nothing here knows about any project's tools. A tool is
 * a write when its annotations say readOnlyHint: false.
 */

const { TICKET_RE } = require("./uploadCore");

const EVENTS = Object.freeze({ CONNECT: "connect", TOOL_CALL: "tool_call", UPLOAD: "upload" });
const OUTCOMES = Object.freeze({ OK: "ok", ERROR: "error", INVALID: "invalid", UNKNOWN_TOOL: "unknown_tool" });

const MAX_ARGS_CHARS = 4000;
const MAX_RESULT_CHARS = 2000;
const MAX_ERROR_CHARS = 1000;
const MAX_NAME_CHARS = 200;
const MAX_REASON_CHARS = 500;

const LIST_DEFAULT_LIMIT = 50;
const LIST_MAX_LIMIT = 200;
const YMD_RE = /^\d{4}-\d{2}-\d{2}$/;
const ID_RE = /^\d{1,15}$/;
const USER_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const TOOL_RE = /^[a-z0-9_]{1,100}$/;

function cut(value, max) {
  if (value === undefined || value === null) return null;
  const s = String(value);
  return s.length <= max ? s : `${s.slice(0, max - 1)}…`;
}

/** Tool arguments as a JSON string for a json column; always valid JSON, never over the cap. */
function serializeArgs(args) {
  if (args === undefined || args === null) return null;
  let json;
  try {
    json = JSON.stringify(args);
  } catch {
    return JSON.stringify({ _unserializable: true });
  }
  if (json === undefined) return null;
  if (json.length <= MAX_ARGS_CHARS) return json;
  return JSON.stringify({ _truncated: true, preview: json.slice(0, MAX_ARGS_CHARS) });
}

/** "MCP: Claude" (the session label oauthStore passes to createSession) → "Claude". */
function clientNameFromUserAgent(userAgent) {
  if (typeof userAgent !== "string" || !userAgent) return null;
  return cut(userAgent.replace(/^MCP:\s*/, ""), MAX_NAME_CHARS);
}

function redirectHost(uri) {
  try {
    return new URL(uri).host;
  } catch {
    return null;
  }
}

// ---- redaction --------------------------------------------------------------
//
// Runs on a tool_call row before it is stored. A rule is a field name
// ("password": that key at any depth) or a dotted path from the root
// ("card.number", "by.*.secret": * is any one key). Names match in any letter
// case and arrays are transparent (a rule sees through them). A matched
// value, whatever its type, becomes REDACTED: the key stays, so the log still
// shows the field was sent.
//
// The same rules run on a write's result when the tool returned an object.
// Free text (a text result, the error, the model's `reason`) has no fields,
// so every value the rules removed is also scrubbed from those strings when it
// is at least MIN_SCRUB_CHARS long. A custom function runs last.

const REDACTED = "[REDACTED]";
const MIN_SCRUB_CHARS = 4;
const MAX_RULE_CHARS = 200;
const MAX_REDACT_DEPTH = 50;

function parseRules(fields, what) {
  if (!Array.isArray(fields)) throw new Error(`${what}: redact fields must be an array of field names or dotted paths`);
  return fields.map((f) => {
    const path = typeof f === "string" && f.length <= MAX_RULE_CHARS ? f.trim().toLowerCase().split(".") : [""];
    if (path.some((seg) => seg === "")) throw new Error(`${what}: bad redact rule ${JSON.stringify(f)} (a field name, or a dotted path like "card.number")`);
    return path;
  });
}

/**
 * Validates createConnector's `activity.redact` once, at startup.
 * @param {string[]|{fields?: string[], custom?: Function}} [input]
 * @returns {{rules: string[][], custom: Function|undefined}}
 */
function redactionConfig(input) {
  if (input === undefined || input === null) return { rules: [], custom: undefined };
  if (Array.isArray(input)) return { rules: parseRules(input, "activity.redact"), custom: undefined };
  if (typeof input !== "object") throw new Error("activity.redact must be an array of fields or { fields, custom }");
  if (input.custom !== undefined && typeof input.custom !== "function") throw new Error("activity.redact.custom must be a function");
  return { rules: parseRules(input.fields || [], "activity.redact"), custom: input.custom };
}

/**
 * A tool's own `redact`: an array of rules added to the global ones, or
 * { fields, replaceGlobal: true } to use only these for this tool.
 */
function toolRedaction(input) {
  if (input === undefined || input === null) return { rules: [], replaceGlobal: false };
  if (Array.isArray(input)) return { rules: parseRules(input, "tool redact"), replaceGlobal: false };
  if (typeof input !== "object") throw new Error("tool redact must be an array of fields or { fields, replaceGlobal }");
  return { rules: parseRules(input.fields || [], "tool redact"), replaceGlobal: input.replaceGlobal === true };
}

function ruleMatches(rule, path) {
  if (rule.length === 1) return rule[0] === path[path.length - 1];
  return rule.length === path.length && rule.every((seg, i) => seg === "*" || seg === path[i]);
}

/** Every string and number under a removed value, for scrubbing free text. */
function collectSecrets(value, into, depth = 0) {
  if (depth > MAX_REDACT_DEPTH || value === null || value === undefined) return;
  if (typeof value === "string" || typeof value === "number") {
    if (String(value).length >= MIN_SCRUB_CHARS) into.add(String(value));
  } else if (typeof value === "object") {
    for (const v of Object.values(value)) collectSecrets(v, into, depth + 1);
  }
}

/** A redacted copy of a JSON value. Removed values are added to `secrets`. */
function redactTree(node, rules, secrets, path = [], depth = 0) {
  if (depth > MAX_REDACT_DEPTH) return REDACTED;
  if (Array.isArray(node)) return node.map((el) => redactTree(el, rules, secrets, path, depth + 1));
  if (!node || typeof node !== "object") return node;
  // fromEntries, not assignment: a key named "__proto__" must stay a key.
  return Object.fromEntries(
    Object.entries(node).map(([key, value]) => {
      const here = [...path, key.toLowerCase()];
      if (!rules.some((r) => ruleMatches(r, here))) return [key, redactTree(value, rules, secrets, here, depth + 1)];
      collectSecrets(value, secrets);
      return [key, REDACTED];
    }),
  );
}

function scrub(text, secrets) {
  if (typeof text !== "string" || secrets.size === 0) return text;
  let out = text;
  // Longest first, so a value that contains another is removed whole.
  for (const secret of [...secrets].sort((x, y) => y.length - x.length)) {
    out = out.split(secret).join(REDACTED);
    const escaped = JSON.stringify(secret).slice(1, -1); // as it appears inside a JSON string
    if (escaped !== secret) out = out.split(escaped).join(REDACTED);
  }
  return out;
}

const textOrNull = (v) => v === null || v === undefined || typeof v === "string";

/**
 * The four free-form fields of a tool_call row, redacted. With no rule and
 * no custom function it returns them untouched. Any failure (a custom
 * function that throws or returns the wrong shape, a result that cannot be
 * walked) stores whole-field markers: never the raw values, never no row.
 */
function redactCall(call, { rules: globalRules = [], custom, logger = console } = {}) {
  const failed = call.outcome !== OUTCOMES.OK;
  const raw = { arguments: call.args, reason: call.reason ?? null, result: !failed && call.isWrite ? (call.text ?? null) : null, error: failed ? (call.text ?? null) : null };
  try {
    const own = toolRedaction(call.redact);
    const rules = own.replaceGlobal ? own.rules : [...globalRules, ...own.rules];
    if (rules.length === 0 && !custom) return raw;
    const out = { ...raw };
    if (rules.length > 0) {
      const secrets = new Set();
      out.arguments = redactTree(raw.arguments, rules, secrets);
      if (raw.result !== null && call.value !== undefined && typeof call.value !== "string") {
        // The same text the model got (protocol.textResult), from the redacted value.
        out.result = JSON.stringify(redactTree(JSON.parse(JSON.stringify(call.value)), rules, secrets), null, 1);
      }
      out.result = scrub(out.result, secrets);
      out.error = scrub(out.error, secrets);
      out.reason = scrub(out.reason, secrets);
    }
    if (custom) {
      const changed = custom({ tool: call.name, outcome: call.outcome, isWrite: Boolean(call.isWrite), ...out });
      if (!changed || typeof changed !== "object" || Array.isArray(changed) || typeof changed.then === "function") {
        throw new Error("activity.redact.custom must return an object (not a promise)");
      }
      for (const k of ["arguments", "reason", "result", "error"]) if (k in changed) out[k] = changed[k];
      if (!textOrNull(out.reason) || !textOrNull(out.result) || !textOrNull(out.error)) {
        throw new Error("activity.redact.custom must return reason, result and error as strings or null");
      }
    }
    return out;
  } catch (err) {
    // The message may quote the row; only the tool and the error's name are logged.
    logger.error(`[mcp-activity] redaction failed for tool=${call.name} (${err && err.name}); stored markers instead`);
    return {
      arguments: { _redaction_failed: true },
      reason: raw.reason === null ? null : REDACTED,
      result: raw.result === null ? null : REDACTED,
      error: raw.error === null ? null : REDACTED,
    };
  }
}

/**
 * Removes every upload ticket (uploadCore.TICKET_RE) from a string, or from
 * the keys and string values of an object or array; past the depth cap the
 * whole value is replaced, as redactTree does. A ticket is a short-lived
 * credential, so it is taken out by shape, on every row, whatever the host's
 * own redaction rules are.
 */
function scrubTickets(value, depth = 0) {
  if (typeof value === "string") return value.replace(TICKET_RE, REDACTED);
  if (!value || typeof value !== "object") return value;
  if (depth > MAX_REDACT_DEPTH) return REDACTED;
  if (Array.isArray(value)) return value.map((v) => scrubTickets(v, depth + 1));
  // The arguments are as the model sent them, unknown keys included.
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k.replace(TICKET_RE, REDACTED), scrubTickets(v, depth + 1)]));
}

function isWriteTool(tool) {
  return Boolean(tool && tool.annotations && tool.annotations.readOnlyHint === false);
}

/**
 * Row for one tools/call. `call` is what mcpProtocol reports to onToolCall;
 * `who` is the authenticated caller from mcpRouter.js. The result text is
 * kept only for writes (it carries the id Daftra created or changed); read
 * results are reports and can be large, so only their size is implied by
 * the outcome.
 *
 * `redaction` is redactionConfig(...) plus a logger; `call.redact` is the
 * tool's own rules and `call.value` the raw value the handler returned.
 * `redaction.scrubTickets` (set when upload links are on) also removes
 * every upload ticket; without it a row is what it always was.
 */
function buildToolCallEntry(call, who, redaction) {
  let safe = redactCall(call, redaction);
  if (redaction && redaction.scrubTickets === true) {
    // Before the caps below: a ticket cut in half would no longer match. (A reason or result the
    // protocol already cut is fine: a cut ticket fails its auth tag, and what is left is still removed.)
    safe = { arguments: scrubTickets(safe.arguments), reason: scrubTickets(safe.reason), result: scrubTickets(safe.result), error: scrubTickets(safe.error) };
  }
  return {
    event: EVENTS.TOOL_CALL,
    user_id: who.userId,
    session_id: who.sessionId == null ? null : cut(who.sessionId, 64),
    client_id: null,
    client_name: clientNameFromUserAgent(who.userAgent),
    tool: cut(call.name, 100),
    is_write: call.isWrite ? 1 : 0,
    outcome: call.outcome,
    arguments: serializeArgs(safe.arguments),
    reason: cut(safe.reason, MAX_REASON_CHARS),
    result_excerpt: cut(safe.result, MAX_RESULT_CHARS),
    error_message: cut(safe.error, MAX_ERROR_CHARS),
    duration_ms: Number.isFinite(call.durationMs) ? Math.max(0, Math.round(call.durationMs)) : null,
    ip: cut(who.ip, 64),
  };
}

/** Row for a completed sign-in on the connector's login page. */
function buildConnectEntry({ userId, clientId, clientName, redirectUri, ip }) {
  return {
    event: EVENTS.CONNECT,
    user_id: userId,
    session_id: null,
    client_id: cut(clientId, 64),
    client_name: cut(clientName, MAX_NAME_CHARS),
    tool: null,
    is_write: 0,
    outcome: OUTCOMES.OK,
    arguments: serializeArgs({ redirect_host: redirectHost(redirectUri) }),
    reason: null,
    result_excerpt: null,
    error_message: null,
    duration_ms: null,
    ip: cut(ip, 64),
  };
}

/**
 * Row for one upload through an upload link (uploadRouter.js): who sent how
 * much of what to which host route. Never the file, never the name the
 * client gave it. `detail` is the host's own error string, when it sent one.
 */
function buildUploadEntry({ userId, linkId, method, path, mime, bytes, label, outcome, code, status, detail, ip, durationMs }) {
  const failed = outcome !== OUTCOMES.OK;
  const args = { link_id: linkId, method, path, mime, bytes, label };
  for (const k of Object.keys(args)) if (args[k] === undefined || args[k] === null) delete args[k];
  return {
    event: EVENTS.UPLOAD,
    user_id: userId,
    session_id: null,
    client_id: null,
    client_name: null,
    tool: null,
    is_write: 1,
    outcome: failed ? OUTCOMES.ERROR : OUTCOMES.OK,
    arguments: serializeArgs(scrubTickets(args)),
    reason: null,
    result_excerpt: null,
    error_message: failed ? cut(scrubTickets([code, status, detail].filter((x) => x !== undefined && x !== null && x !== "").join(": ")), MAX_ERROR_CHARS) : null,
    duration_ms: Number.isFinite(durationMs) ? Math.max(0, Math.round(durationMs)) : null,
    ip: cut(ip, 64),
  };
}

/**
 * Reads what a host's authorizeActivityAccess hook returned:
 *   true or { scope: "all" }          → { all: true }: every row, any filter
 *   { scope: "own", userId }          → { userId }: only that user's rows
 *   anything else                     → null: refused
 * Strict on purpose. A shape this does not know is a refusal, never a yes.
 */
function resolveActivityAccess(result) {
  if (result === true) return { all: true };
  if (!result || typeof result !== "object" || Array.isArray(result)) return null;
  if (result.scope === "all") return { all: true };
  if (result.scope === "own" && (typeof result.userId === "string" || typeof result.userId === "number") && USER_ID_RE.test(String(result.userId))) {
    return { userId: String(result.userId) };
  }
  return null;
}

/**
 * Validates the listing filters (query string of the activity router).
 * Unknown or malformed values are dropped, never passed to SQL.
 */
function parseListFilters(q = {}) {
  const f = { limit: LIST_DEFAULT_LIMIT };
  const n = Number.parseInt(q.limit, 10);
  if (Number.isFinite(n)) f.limit = Math.min(Math.max(n, 1), LIST_MAX_LIMIT);
  if (ID_RE.test(String(q.before_id ?? ""))) f.beforeId = Number(q.before_id);
  if (USER_ID_RE.test(String(q.user_id ?? ""))) f.userId = String(q.user_id);
  if (TOOL_RE.test(String(q.tool ?? ""))) f.tool = q.tool;
  if (Object.values(EVENTS).includes(q.event)) f.event = q.event;
  if (Object.values(OUTCOMES).includes(q.outcome)) f.outcome = q.outcome;
  if (q.writes_only === "1" || q.writes_only === "true") f.writesOnly = true;
  if (YMD_RE.test(String(q.from ?? ""))) f.from = q.from;
  if (YMD_RE.test(String(q.to ?? ""))) f.to = q.to;
  return f;
}

/** WHERE clause + params for the listing, newest first, keyset-paged on id. */
function buildListWhere(f) {
  const where = [];
  const params = [];
  const add = (clause, ...values) => {
    where.push(clause);
    params.push(...values);
  };
  if (f.beforeId) add("l.id < ?", f.beforeId);
  if (f.userId) add("l.user_id = ?", f.userId);
  if (f.tool) add("l.tool = ?", f.tool);
  if (f.event) add("l.event = ?", f.event);
  if (f.outcome) add("l.outcome = ?", f.outcome);
  if (f.writesOnly) add("l.is_write = 1");
  // A day is a plain range on the database session's clock: pin the pool's time zone.
  if (f.from) add("l.created_at >= ?", `${f.from} 00:00:00`);
  if (f.to) add("l.created_at < DATE_ADD(?, INTERVAL 1 DAY)", f.to);
  return { sql: where.length ? `WHERE ${where.join(" AND ")}` : "", params };
}

module.exports = {
  EVENTS,
  OUTCOMES,
  MAX_ARGS_CHARS,
  MAX_RESULT_CHARS,
  MAX_ERROR_CHARS,
  LIST_DEFAULT_LIMIT,
  LIST_MAX_LIMIT,
  REDACTED,
  MIN_SCRUB_CHARS,
  redactionConfig,
  toolRedaction,
  redactCall,
  serializeArgs,
  clientNameFromUserAgent,
  isWriteTool,
  buildToolCallEntry,
  buildConnectEntry,
  buildUploadEntry,
  scrubTickets,
  resolveActivityAccess,
  parseListFilters,
  buildListWhere,
};
