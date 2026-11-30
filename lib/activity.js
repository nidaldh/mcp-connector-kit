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

const EVENTS = Object.freeze({ CONNECT: "connect", TOOL_CALL: "tool_call" });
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

function isWriteTool(tool) {
  return Boolean(tool && tool.annotations && tool.annotations.readOnlyHint === false);
}

/**
 * Row for one tools/call. `call` is what mcpProtocol reports to onToolCall;
 * `who` is the authenticated caller from mcpRouter.js. The result text is
 * kept only for writes (it carries the id Daftra created or changed); read
 * results are reports and can be large, so only their size is implied by
 * the outcome.
 */
function buildToolCallEntry(call, who) {
  const failed = call.outcome !== OUTCOMES.OK;
  return {
    event: EVENTS.TOOL_CALL,
    user_id: who.userId,
    session_id: who.sessionId == null ? null : cut(who.sessionId, 64),
    client_id: null,
    client_name: clientNameFromUserAgent(who.userAgent),
    tool: cut(call.name, 100),
    is_write: call.isWrite ? 1 : 0,
    outcome: call.outcome,
    arguments: serializeArgs(call.args),
    reason: cut(call.reason, MAX_REASON_CHARS),
    result_excerpt: !failed && call.isWrite ? cut(call.text, MAX_RESULT_CHARS) : null,
    error_message: failed ? cut(call.text, MAX_ERROR_CHARS) : null,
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
  serializeArgs,
  clientNameFromUserAgent,
  isWriteTool,
  buildToolCallEntry,
  buildConnectEntry,
  parseListFilters,
  buildListWhere,
};
