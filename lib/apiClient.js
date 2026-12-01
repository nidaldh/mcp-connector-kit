"use strict";

/**
 * ctx.api for tools: a loopback HTTP call to the host's own API carrying the
 * connected user's token, so every route guard applies exactly as in the
 * host's UI. HTTP failures become readable tool messages. Pure apart from
 * fetch (injectable): test/apiClient.test.js covers it.
 */

const { RESERVED_HEADERS } = require("./tools");

const DEFAULT_TIMEOUT_MS = 130_000;
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const HEADER_VALUE_RE = /^[\t\x20-\x7e]*$/;
const READ_METHODS = ["GET", "HEAD"];

/**
 * A tool's own headers, checked before anything is sent: a header fetch
 * would refuse must not surface as "no answer, the change MAY have been
 * made". These are the tool author's mistakes, so they throw a plain Error.
 */
function toolHeaders(headers) {
  const out = [];
  for (const [name, raw] of Object.entries(headers || {})) {
    if (raw === undefined || raw === null) continue;
    if (RESERVED_HEADERS.includes(name.toLowerCase())) throw new Error(`ctx.api: the ${name} header is set by the connector`);
    const value = String(raw);
    if (!HEADER_NAME_RE.test(name) || !HEADER_VALUE_RE.test(value)) throw new Error(`ctx.api: bad header ${JSON.stringify(name)} (printable ASCII only)`);
    out.push([name, value]);
  }
  return out;
}

function defaultBase() {
  return process.env.MCP_INTERNAL_API_BASE || `http://127.0.0.1:${parseInt(process.env.PORT || "3000", 10)}`;
}

function toolError(message) {
  const err = new Error(message);
  err.toolMessage = message;
  return err;
}

/** Every user-facing sentence, so a host can name itself ("Reconnect the Atad connector"). */
function defaultMessages(appName = "the app") {
  return {
    noAnswerRead: (errName) => `${appName} did not answer (${errName}). Try again.`,
    noAnswerWrite: (errName) =>
      `No answer from ${appName} (${errName}). The change MAY have been made: do not retry; check it in ${appName} first.`,
    unauthorized: () => `Session expired. Ask the user to reconnect the connector.`,
    forbidden: (detail) => `Forbidden: this user is not allowed to do this in ${appName} (a missing role or permission). ${detail}`,
    notFound: (detail) => `Not found. ${detail}`,
    conflict: (detail, code) => `Conflict (${code || "409"}): ${detail}`,
    other: (status, detail) => `${appName} error ${status}: ${detail}`,
  };
}

/**
 * Builds ctx.api for one request.
 * @param {string} token  the user's access token (the host's session token)
 * @param {object} [o]
 * @param {Function} [o.fetchImpl]
 * @param {string} [o.base]        loopback origin, default MCP_INTERNAL_API_BASE or http://127.0.0.1:$PORT
 * @param {number} [o.timeoutMs]   default 130 s; keep it above the host's slowest write
 * @param {object} [o.messages]    overrides for defaultMessages()
 * @param {string} [o.appName]
 * @param {object} [o.idempotency] { header, key(n) }: sent on every write (not GET/HEAD) unless
 *                                 the tool sends that header itself; n counts this api's writes
 *
 * The returned api(method, path, { query, body, headers }) sets Authorization,
 * Accept and Content-Type itself. A tool's `headers` are added to those; it
 * cannot set Authorization, Cookie, Host or the other RESERVED_HEADERS.
 */
function makeApi(token, { fetchImpl = fetch, base = defaultBase(), timeoutMs = DEFAULT_TIMEOUT_MS, messages, appName, idempotency } = {}) {
  const m = { ...defaultMessages(appName), ...(messages || {}) };
  const origin = new URL(base).origin;
  let writes = 0;
  return async function api(method, path, { query, body, headers } = {}) {
    const url = new URL(path, base);
    if (url.origin !== origin) throw toolError("Refused: the path left the API origin.");
    const own = toolHeaders(headers);
    const sent = new Map([["accept", ["Accept", "application/json"]]]);
    if (!READ_METHODS.includes(String(method).toUpperCase())) {
      const n = writes++;
      if (idempotency && idempotency.header) sent.set(idempotency.header.toLowerCase(), [idempotency.header, idempotency.key(n)]);
    }
    for (const [name, value] of own) sent.set(name.toLowerCase(), [name, value]);
    sent.set("authorization", ["Authorization", `Bearer ${token}`]);
    if (body !== undefined) sent.set("content-type", ["Content-Type", "application/json"]);
    for (const [k, v] of Object.entries(query || {})) {
      if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
    }
    let res;
    try {
      res = await fetchImpl(url, {
        method,
        headers: Object.fromEntries(sent.values()),
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      throw toolError(method === "GET" ? m.noAnswerRead(err.name) : m.noAnswerWrite(err.name));
    }
    const text = await res.text();
    let data;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (res.ok) return data;
    const detail = data && typeof data === "object" ? data.error || JSON.stringify(data) : String(data || "").slice(0, 500);
    if (res.status === 401) throw toolError(m.unauthorized(detail));
    if (res.status === 403) throw toolError(m.forbidden(detail));
    if (res.status === 404) throw toolError(m.notFound(detail));
    if (res.status === 409) throw toolError(m.conflict(detail, data && data.code));
    throw toolError(m.other(res.status, detail));
  };
}

module.exports = { makeApi, defaultBase, defaultMessages, toolError, DEFAULT_TIMEOUT_MS };
