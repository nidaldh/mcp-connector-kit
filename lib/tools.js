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
 */
function defineTool({ name, title, description, schema = {}, annotations = READ, handler }) {
  if (!NAME_RE.test(String(name))) throw new Error(`defineTool: bad tool name ${JSON.stringify(name)} (use snake_case)`);
  if (typeof handler !== "function") throw new Error(`defineTool(${name}): handler must be a function`);
  if (!description) throw new Error(`defineTool(${name}): description is required`);
  if (schema && Object.prototype.hasOwnProperty.call(schema, "reason")) {
    throw new Error(`defineTool(${name}): "reason" is added by the protocol; do not declare it`);
  }
  return { name, title: title || name, description, inputSchema: z.object(schema).strict(), annotations: { title: title || name, ...annotations }, handler };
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

/**
 * A stable idempotency key from a user and the content of a create, so a
 * model that retries the same create (after a timeout, or by re-asking)
 * replays the first one instead of making it twice. It only helps if the
 * route itself honours the key. Two genuinely identical creates need some
 * field that differs (a note).
 */
function idempotencyKey(prefix, userId, parts) {
  const canonical = JSON.stringify([userId, ...parts.map((p) => (p === undefined ? null : p))]);
  return `${prefix}:${crypto.createHash("sha256").update(canonical).digest("hex").slice(0, 48)}`;
}

module.exports = { READ, CREATE, UPDATE, defineTool, validateTools, clean, idempotencyKey };
