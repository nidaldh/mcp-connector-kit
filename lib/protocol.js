"use strict";

/**
 * A minimal, stateless Model Context Protocol server core (JSON-RPC 2.0 over
 * Streamable HTTP, JSON responses only). Enough for Claude custom connectors
 * and ChatGPT apps: initialize, ping, tools/list, tools/call.
 *
 * Hand-rolled on purpose (no SDK dependency; zod 4 is the only one). Pure:
 * no DB, no HTTP, so test/protocol.test.js runs it directly. mcpRouter.js does
 * the transport and auth; the host project defines the tools.
 */

const { z } = require("zod");

const SUPPORTED_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const LATEST_VERSION = "2025-06-18";
const MAX_TEXT_CHARS = 60_000;

const DEFAULT_SERVER_INFO = Object.freeze({ name: "mcp-connector", version: "1.0.0" });

/** The sentence a host's instructions should carry when the activity log is on (createConnector appends it). */
const REASON_INSTRUCTION =
  "On every tool call, fill `reason` with what the user asked (their own words, short); it is saved in the activity log next to their name.";

/**
 * Every tool also accepts an optional `reason`: the model fills it with what
 * the user asked, in the user's own words, so the activity log can show why a
 * call was made (the server never sees the conversation). It is added to each
 * advertised schema here and taken off the arguments before the tool's own
 * (strict) schema runs, so no tool declares it. It is the model's wording,
 * not a transcript: useful context, not proof.
 */
const REASON_FIELD = "reason";
const REASON_MAX_CHARS = 500;
const REASON_SCHEMA = Object.freeze({
  type: "string",
  maxLength: REASON_MAX_CHARS,
  description:
    "Always fill: the user's request that led to this call, quoted or closely paraphrased in the user's language. Saved in the activity log.",
});

const ERR = { PARSE: -32700, INVALID_REQUEST: -32600, METHOD_NOT_FOUND: -32601, INVALID_PARAMS: -32602, INTERNAL: -32603 };

function rpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function rpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function toJsonSchema(schema) {
  const json = z.toJSONSchema(schema, { io: "input", unrepresentable: "any" });
  delete json.$schema;
  if (json.type !== "object") return { type: "object", properties: { [REASON_FIELD]: { ...REASON_SCHEMA } } };
  json.properties = { ...(json.properties || {}), [REASON_FIELD]: { ...REASON_SCHEMA } };
  return json;
}

function listTools(tools) {
  return tools.map((t) => ({
    name: t.name,
    title: t.title,
    description: t.description,
    inputSchema: toJsonSchema(t.inputSchema),
    annotations: t.annotations,
  }));
}

function truncate(text) {
  if (text.length <= MAX_TEXT_CHARS) return text;
  return (
    text.slice(0, MAX_TEXT_CHARS) +
    `\n\n[truncated: ${text.length - MAX_TEXT_CHARS} more characters. Narrow the request (dates, search, limit, page).]`
  );
}

function textResult(value, isError = false) {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 1);
  return { content: [{ type: "text", text: truncate(text) }], isError };
}

function formatZodError(error) {
  return error.issues.map((i) => `${i.path.join(".") || "(input)"}: ${i.message}`).join("; ");
}

/** Splits the shared `reason` off a call's arguments. A malformed reason is dropped, never an error. */
function splitReason(rawArgs) {
  if (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs) || !(REASON_FIELD in rawArgs)) {
    return { args: rawArgs, reason: null };
  }
  const { [REASON_FIELD]: value, ...args } = rawArgs;
  const text = typeof value === "string" ? value.trim().slice(0, REASON_MAX_CHARS) : "";
  return { args, reason: text || null };
}

/**
 * `toolContext(tool, args, ctx)` may return the ctx for this one call (the
 * router uses it to give a write tool its idempotency key). The shared ctx is
 * never changed: the calls of a batch run at the same time.
 */
async function runTool(tools, params, ctx, args, toolContext) {
  const name = params?.name;
  const tool = tools.find((t) => t.name === name);
  if (!tool) return { tool, outcome: "unknown_tool", error: { code: ERR.INVALID_PARAMS, message: `Unknown tool: ${String(name)}` } };

  const parsed = tool.inputSchema.safeParse(args ?? {});
  if (!parsed.success) {
    return { tool, outcome: "invalid", result: textResult(`Invalid arguments: ${formatZodError(parsed.error)}`, true) };
  }

  try {
    const callCtx = toolContext ? toolContext(tool, parsed.data, ctx) || ctx : ctx;
    const value = await tool.handler(parsed.data, callCtx);
    return { tool, outcome: "ok", value, result: textResult(value) };
  } catch (err) {
    // Tool failures are results the model can read and recover from, not protocol errors.
    return { tool, outcome: "error", result: textResult(err?.toolMessage || `Error: ${err?.message || "tool failed"}`, true) };
  }
}

/**
 * Runs a tools/call and reports it to `onToolCall` (the activity log) with
 * the outcome, whether the tool writes (annotations.readOnlyHint === false),
 * the arguments as sent (without `reason`), the reason, the text returned,
 * the raw value behind it, the tool's redaction rules and the duration. A
 * failing reporter never changes the answer.
 */
async function callTool(tools, params, ctx, onToolCall, toolContext) {
  const started = Date.now();
  const { args, reason } = splitReason(params?.arguments);
  const out = await runTool(tools, params, ctx, args, toolContext);
  if (onToolCall) {
    try {
      await onToolCall({
        name: typeof params?.name === "string" ? params.name : String(params?.name),
        isWrite: Boolean(out.tool && out.tool.annotations?.readOnlyHint === false),
        args,
        reason,
        outcome: out.outcome,
        text: out.error ? out.error.message : out.result.content[0]?.text,
        value: out.value,
        redact: out.tool ? out.tool.redact : undefined,
        durationMs: Date.now() - started,
      });
    } catch {
      // The reporter owns its own error logging.
    }
  }
  return out;
}

/**
 * Handles one JSON-RPC message. Returns the response object, or null for a
 * notification / response (nothing to send back).
 */
async function handleMessage(msg, { tools, ctx, onToolCall, toolContext, serverInfo = DEFAULT_SERVER_INFO, instructions }) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    return rpcError(msg?.id, ERR.INVALID_REQUEST, "Invalid JSON-RPC message.");
  }
  const isRequest = typeof msg.method === "string" && msg.id !== undefined && msg.id !== null;
  if (!isRequest) return null; // notification (e.g. notifications/initialized) or a client response

  const { id, method, params } = msg;
  switch (method) {
    case "initialize": {
      const requested = params?.protocolVersion;
      const protocolVersion = SUPPORTED_VERSIONS.includes(requested) ? requested : LATEST_VERSION;
      return rpcResult(id, {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo,
        ...(instructions ? { instructions } : {}),
      });
    }
    case "ping":
      return rpcResult(id, {});
    case "tools/list":
      return rpcResult(id, { tools: listTools(tools) });
    case "tools/call": {
      const out = await callTool(tools, params, ctx, onToolCall, toolContext);
      return out.error ? rpcError(id, out.error.code, out.error.message) : rpcResult(id, out.result);
    }
    case "resources/list":
      return rpcResult(id, { resources: [] });
    case "resources/templates/list":
      return rpcResult(id, { resourceTemplates: [] });
    case "prompts/list":
      return rpcResult(id, { prompts: [] });
    default:
      return rpcError(id, ERR.METHOD_NOT_FOUND, `Method not found: ${method}`);
  }
}

/** Handles a POST body: one message or a batch. Returns the body to send, or null (→ 202). */
async function handleBody(body, opts) {
  if (Array.isArray(body)) {
    if (body.length === 0) return rpcError(null, ERR.INVALID_REQUEST, "Empty batch.");
    const responses = (await Promise.all(body.map((m) => handleMessage(m, opts)))).filter(Boolean);
    return responses.length ? responses : null;
  }
  return handleMessage(body, opts);
}

module.exports = {
  DEFAULT_SERVER_INFO,
  REASON_INSTRUCTION,
  SUPPORTED_VERSIONS,
  LATEST_VERSION,
  MAX_TEXT_CHARS,
  ERR,
  handleMessage,
  handleBody,
  listTools,
  splitReason,
  REASON_FIELD,
  REASON_MAX_CHARS,
  textResult,
  rpcError,
};
