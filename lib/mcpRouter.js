"use strict";

/**
 * POST <mcpPath> — the MCP endpoint (Streamable HTTP, stateless, JSON
 * responses). Mount it with app.use("/mcp", router).
 *
 * Auth: `Authorization: Bearer <token>`, where the token is the host's own
 * session token issued through the OAuth flow. A missing or dead token
 * answers 401 with the RFC 9728 pointer that starts the client's OAuth flow.
 * Tools reach data only through ctx.api, a loopback call with the same token.
 */

const express = require("express");
const { handleBody, rpcError, ERR } = require("./protocol");
const { publicOrigin: resolveOrigin } = require("./oauthCore");
const { makeApi, defaultBase } = require("./apiClient");
const { makeUploadLink } = require("./uploadCore");
const { idempotencyConfig, callIdempotencyKey, usesIdempotencyKey } = require("./tools");

/**
 * @param {object} o
 * @param {object} o.hooks          needs verifyToken(token) → { user, sessionId?, userAgent? } | null
 * @param {Array}  o.tools
 * @param {object} [o.serverInfo]
 * @param {string} [o.instructions]
 * @param {object} [o.api]          options for makeApi (base, timeoutMs, messages, appName)
 * @param {object} [o.idempotency] { header, prefix, separator } for the automatic key (tools.idempotencyConfig)
 * @param {object|null} [o.uploads] uploadCore.uploadsConfig(...); with it, ctx.uploadLink mints upload links
 * @param {Function} [o.onToolCall] async (call, who)
 * @param {string} [o.publicOrigin]
 * @param {string} [o.mcpPath]
 * @param {string} [o.realm]
 * @param {object} [o.logger]
 */
function createMcpRouter({ hooks, tools, serverInfo, instructions, api = {}, idempotency, uploads = null, onToolCall, publicOrigin, mcpPath = "/mcp", realm = "mcp", logger = console }) {
  const router = express.Router();
  const idem = idempotencyConfig(idempotency);

  function noUploads() {
    throw new Error("ctx.uploadLink: uploads are not configured (createConnector({ uploads: { secret } }))");
  }

  function unauthorized(req, res) {
    const origin = resolveOrigin({ envOrigin: publicOrigin, protocol: req.protocol, host: req.get("host") });
    res.set("WWW-Authenticate", `Bearer realm="${realm}", resource_metadata="${origin}/.well-known/oauth-protected-resource${mcpPath}"`);
    return res.status(401).json(rpcError(null, ERR.INVALID_REQUEST, "Unauthorized"));
  }

  router.post("/", express.json({ limit: "1mb" }), async (req, res) => {
    const header = req.headers.authorization || "";
    if (!header.startsWith("Bearer ")) return unauthorized(req, res);
    const token = header.slice(7).trim();
    let session;
    try {
      session = token ? await hooks.verifyToken(token) : null;
    } catch (err) {
      // The host could not answer, which says nothing about the token. A 401
      // here would send every client into re-authorization on a host restart.
      logger.error("[mcp] verifyToken failed:", err.message);
      res.set("Retry-After", "5");
      return res.status(503).json(rpcError(req.body && req.body.id, ERR.INTERNAL, "Service unavailable, try again"));
    }
    if (!session || !session.user) return unauthorized(req, res);

    // On the shared ctx, so the per-call copy below carries it too.
    const uploadLink = uploads
      ? makeUploadLink({
          config: uploads,
          origin: resolveOrigin({ envOrigin: publicOrigin, protocol: req.protocol, host: req.get("host") }),
          apiBase: api.base || defaultBase(),
          token,
          userId: session.user.id,
        })
      : noUploads;
    const ctx = { user: session.user, api: makeApi(token, api), uploadLink };
    const who = { userId: session.user.id, sessionId: session.sessionId, userAgent: session.userAgent, ip: req.ip };
    const report = onToolCall ? (call) => onToolCall(call, who) : undefined;
    // A write tool's call gets its own ctx: the key of this call, and an api
    // that sends it. Built per call, because a batch shares `ctx`.
    const toolContext = (tool, args) => {
      if (!usesIdempotencyKey(tool)) return ctx;
      const key = (n) => callIdempotencyKey(idem, { userId: session.user.id, tool: tool.name, args }, n);
      return { ...ctx, idempotencyKey: key(0), api: makeApi(token, { ...api, idempotency: idem.header ? { header: idem.header, key } : undefined }) };
    };
    try {
      const out = await handleBody(req.body, { tools, ctx, onToolCall: report, toolContext, serverInfo, instructions });
      if (out === null) return res.sendStatus(202);
      return res.status(200).json(out);
    } catch (err) {
      logger.error("[mcp] request failed:", err.message);
      return res.status(500).json(rpcError(req.body && req.body.id, ERR.INTERNAL, "Internal error"));
    }
  });

  // Stateless server: no server-initiated SSE stream and no sessions to delete.
  router.get("/", (req, res) => res.set("Allow", "POST").status(405).json({ error: "Method Not Allowed" }));
  router.delete("/", (req, res) => res.set("Allow", "POST").status(405).json({ error: "Method Not Allowed" }));

  return router;
}

module.exports = { createMcpRouter };
