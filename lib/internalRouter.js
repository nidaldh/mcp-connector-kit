"use strict";

/**
 * Calls from the host INTO the connector, for a host that is not this Node
 * process (the sidecar setup). The mirror image of httpHooks.js, with the
 * same shared secret and the same envelope:
 *
 *   POST <mount>/revokeUser
 *   X-MCP-Hook-Secret: <secret>
 *   { "userId": "5", "deleteSessions": true }
 *
 *   200 { "result": { refreshTokens, codes, sessionIds, sessionsDeleted } }
 *   400 bad body · 403 wrong or missing secret · 503 + Retry-After when the
 *   database or a host hook failed (nothing is half-reported: call again)
 *
 * A Node host does not need this: it calls connector.revokeUser(userId).
 * Never route the mount path publicly. With the secret it logs any user out
 * of their connectors.
 */

const crypto = require("crypto");
const express = require("express");
const { SECRET_HEADER, MIN_SECRET_LENGTH } = require("./httpHooks");

const digest = (value) => crypto.createHash("sha256").update(String(value)).digest();

/**
 * @param {object} o
 * @param {object} o.store    createOAuthStore(...)
 * @param {string} o.secret   the hook secret, at least 32 printable ASCII characters
 * @param {object} [o.logger]
 */
function createInternalRouter({ store, secret, logger = console } = {}) {
  if (typeof secret !== "string" || secret.length < MIN_SECRET_LENGTH || !/^[\x21-\x7e]+$/.test(secret)) {
    throw new Error(`mcp-connector-kit: internalRouter needs a secret of at least ${MIN_SECRET_LENGTH} printable ASCII characters, no spaces`);
  }
  const expected = digest(secret);
  const router = express.Router();

  // Before the body is read. Hashing both sides gives timingSafeEqual equal lengths.
  router.use((req, res, next) => {
    res.set("Cache-Control", "no-store");
    const given = req.get(SECRET_HEADER);
    if (typeof given !== "string" || !crypto.timingSafeEqual(digest(given), expected)) return res.status(403).json({ error: "forbidden" });
    return next();
  });

  router.post("/revokeUser", express.json({ limit: "10kb" }), async (req, res) => {
    const body = req.body;
    const userId = body && typeof body === "object" && !Array.isArray(body) ? body.userId : undefined;
    const idOk = (typeof userId === "string" && userId.length > 0 && userId.length <= 64) || Number.isSafeInteger(userId);
    const flag = body && body.deleteSessions;
    if (!idOk || (flag !== undefined && flag !== null && typeof flag !== "boolean")) {
      return res.status(400).json({ error: "body must be { userId, deleteSessions? }" });
    }
    try {
      return res.json({ result: await store.revokeUser(userId, { deleteSessions: flag !== false }) });
    } catch (err) {
      logger.error("[mcp-internal] revokeUser failed:", err.message);
      res.set("Retry-After", "5");
      return res.status(503).json({ error: "temporarily_unavailable" });
    }
  });

  router.use((req, res) => res.status(404).json({ error: "not found" }));
  // A body that is not JSON, or too large.
  router.use((err, req, res, _next) => res.status(400).json({ error: "body must be a JSON object" }));
  return router;
}

module.exports = { createInternalRouter };
