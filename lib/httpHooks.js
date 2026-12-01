"use strict";

/**
 * The six hooks as HTTP calls, for a host that is not a Node process (a PHP
 * app, say) with the connector running beside it as a sidecar.
 *
 * Contract, one endpoint per hook on the host:
 *
 *   POST <base>/<hookName>
 *   X-MCP-Hook-Secret: <secret>
 *   Content-Type: application/json
 *   { ...named arguments }               (ARGS below)
 *
 *   200 { "result": <value> }            anything else is a failure
 *
 * The envelope exists because PHP's json_encode turns an empty array into
 * `[]` and has no way to send a bare top-level "nothing" that a framework
 * will not rewrite. Every result is validated (zod) and a malformed one
 * throws: the hooks fail closed. Errors name the hook and the HTTP status,
 * never the secret or a token.
 */

const { z } = require("zod");
const { HOOKS } = require("./hooks");

const SECRET_HEADER = "X-MCP-Hook-Secret";
const MIN_SECRET_LENGTH = 32;
const DEFAULT_HOOK_TIMEOUT_MS = 15_000;

/** PHP sends an empty associative array as []. Read it as {}. */
const emptyArrayAsObject = (schema) => z.preprocess((v) => (Array.isArray(v) && v.length === 0 ? {} : v), schema);

/** PHP's habits for "nothing": false, an empty array. */
const isPhpNothing = (v) => v === false || (Array.isArray(v) && v.length === 0);

/** PHP's "nothing" reads as null. */
const nothingAsNull = (schema) => z.preprocess((v) => (isPhpNothing(v) ? null : v), schema);

/** null or PHP's "nothing" reads as {}: an empty outcome, as `outcome || {}` reads a native null. */
const nothingAsEmpty = (schema) => z.preprocess((v) => (v === null || isPhpNothing(v) ? {} : v), schema);

/** null from PHP means "not given". */
const dropNulls = (obj) => Object.fromEntries(Object.entries(obj).filter(([, v]) => v !== null && v !== undefined));

const id = z.union([z.string().min(1).max(64), z.number().int()]);

const RESULT = {
  createSession: z.object({ sessionId: id, token: z.string().min(1).max(4000) }),
  verifyToken: nothingAsNull(z.union([
    z.null(),
    z
      .object({
        user: z.looseObject({ id }),
        sessionId: id.nullish(),
        userAgent: z.string().nullish(),
      })
      .transform(dropNulls),
  ])),
  deleteSession: z.unknown(),
  isUserActive: z.boolean(),
  findSessionIdByToken: nothingAsNull(id.nullable()),
  checkLogin: nothingAsEmpty(
    z
      .object({
        userId: id.nullish(),
        error: z.string().nullish(),
        step: z.string().nullish(),
        notice: z.string().nullish(),
        values: emptyArrayAsObject(z.record(z.string(), z.string())).nullish(),
      })
      .transform(dropNulls),
  ),
};

/**
 * What each hook sends, by name. Every documented key is always present
 * (null when unknown), so a host can index it without a guard. `req` cannot
 * cross the wire: checkLogin gets its user agent instead. Ids arrive as the
 * store keeps them: strings.
 */
const ARGS = {
  createSession: (userId, { label, ip } = {}) => ({ userId, label: label ?? null, ip: ip ?? null }),
  verifyToken: (token) => ({ token }),
  deleteSession: (sessionId) => ({ sessionId }),
  isUserActive: (userId) => ({ userId }),
  findSessionIdByToken: (token) => ({ token }),
  checkLogin: ({ action, fields, ip, req } = {}) => ({
    action,
    fields: fields || {},
    ip: ip ?? null,
    userAgent: (req && typeof req.get === "function" ? req.get("user-agent") : null) ?? null,
  }),
};

const ENVELOPE = z.object({ result: z.unknown() });

/**
 * @param {object} o
 * @param {string} o.base        e.g. http://127.0.0.1:8000/internal/mcp-hooks (never routed publicly)
 * @param {string} o.secret      shared with the host, at least 32 characters
 * @param {number} [o.timeoutMs] per call, default 15 s (checkLogin may send an OTP)
 * @param {Function} [o.fetchImpl]
 * @returns {object} the six hooks, ready for createConnector({ hooks })
 */
function createHttpHooks({ base, secret, timeoutMs = DEFAULT_HOOK_TIMEOUT_MS, fetchImpl = fetch } = {}) {
  let baseUrl;
  try {
    baseUrl = new URL(base.endsWith("/") ? base : `${base}/`);
  } catch {
    throw new Error("mcp-connector-kit: createHttpHooks needs base, an http(s) URL");
  }
  if (baseUrl.protocol !== "http:" && baseUrl.protocol !== "https:") {
    throw new Error("mcp-connector-kit: createHttpHooks base must be http(s)");
  }
  if (baseUrl.search || baseUrl.hash) {
    throw new Error("mcp-connector-kit: createHttpHooks base must not have a query or fragment");
  }
  // Printable ASCII only: anything else makes every fetch throw on the header,
  // which would surface as a 503 on every call instead of here at startup.
  if (typeof secret !== "string" || secret.length < MIN_SECRET_LENGTH || !/^[\x21-\x7e]+$/.test(secret)) {
    throw new Error(`mcp-connector-kit: createHttpHooks needs a secret of at least ${MIN_SECRET_LENGTH} printable ASCII characters, no spaces`);
  }

  function call(hook) {
    const url = new URL(hook, baseUrl);
    const fail = (why) => new Error(`mcp-connector-kit: hook ${hook} failed: ${why}`);
    return async (...args) => {
      let res;
      try {
        res = await fetchImpl(url, {
          method: "POST",
          redirect: "error",
          headers: { [SECRET_HEADER]: secret, "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(ARGS[hook](...args)),
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (err) {
        throw fail(err.name === "TimeoutError" ? "TimeoutError" : `no answer (${err.name})`);
      }
      if (res.status !== 200) {
        // An unread body keeps the socket until the timeout aborts it, and a
        // host answering 500s under load would pile sockets up.
        try {
          const body = res.body;
          if (body && typeof body.cancel === "function") await body.cancel();
          else if (body && typeof body.destroy === "function") body.destroy(); // a Node stream from a custom fetchImpl
        } catch {
          // already closed or errored: nothing left to release
        }
        throw fail(`HTTP ${res.status}`);
      }
      let text;
      try {
        text = await res.text();
      } catch (err) {
        throw fail(err.name === "TimeoutError" ? "TimeoutError" : `answer cut off (${err.name})`);
      }
      let body;
      try {
        body = JSON.parse(text);
      } catch {
        throw fail("the answer is not JSON");
      }
      const envelope = ENVELOPE.safeParse(body);
      if (!envelope.success || !("result" in body)) throw fail('the answer has no "result"');
      const result = RESULT[hook].safeParse(body.result);
      if (!result.success) throw fail(`unexpected result: ${result.error.issues.map((i) => `${i.path.join(".") || "result"} ${i.message}`).join("; ")}`);
      return result.data;
    };
  }

  return Object.fromEntries(HOOKS.map((h) => [h, call(h)]));
}

module.exports = { createHttpHooks, SECRET_HEADER, MIN_SECRET_LENGTH, DEFAULT_HOOK_TIMEOUT_MS, RESULT, ARGS };
