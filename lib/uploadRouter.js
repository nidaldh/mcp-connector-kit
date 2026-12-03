"use strict";

/**
 * The HTTP half of upload links (uploadCore.js is the pure half). Mount it
 * where `uploads.path` says, on a publicly routed path:
 *
 *   GET  <path>/       the upload page (static; the ticket is in the URL fragment)
 *   POST <path>/info   X-MCP-Upload-Ticket → { label, accept, maxBytes, expiresAt }
 *   POST <path>/file   X-MCP-Upload-Ticket + the raw image as the body
 *                      → 200 { ok: true } | 4xx/5xx { error: <code> }
 *
 * The receiver forwards the image to the one host route the ticket names,
 * as multipart, over loopback, with the user's own token: every route guard
 * applies as it does for ctx.api. Nothing of the host's answer is passed
 * back, and the ticket is the only credential (no cookie, so no CSRF).
 */

const crypto = require("crypto");
const express = require("express");
const { TICKET_HEADER, FILENAME_HEADER, IMAGE_TYPES, openTicket, hostUrl, detectImage, safeFileName, uploadIdempotencyKey } = require("./uploadCore");
const { renderUploadPage } = require("./uploadPage");
const { DEFAULT_TIMEOUT_MS } = require("./apiClient");

const CODES = Object.freeze({
  BAD_LINK: "invalid_or_expired_link",
  LINK_EXPIRED: "link_expired",
  TOO_LARGE: "too_large",
  EMPTY: "empty",
  UNSUPPORTED: "unsupported_type",
  FORBIDDEN: "forbidden",
  NOT_FOUND: "not_found",
  CONFLICT: "conflict",
  HOST_ERROR: "host_error",
  NO_ANSWER: "no_answer",
});

/** What the browser is told for a host status. The host's 401 means the session behind the link is gone. */
const HOST_FAILURES = Object.freeze({ 401: [401, CODES.LINK_EXPIRED], 403: [403, CODES.FORBIDDEN], 404: [404, CODES.NOT_FOUND], 409: [409, CODES.CONFLICT] });

const RATE = Object.freeze({ windowMs: 60_000, max: 30 });
const METHODS = Object.freeze(["POST", "PUT"]);

function csp(nonce) {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "style-src 'unsafe-inline'",
    "img-src blob:",
    "connect-src 'self'",
    "form-action 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
}

/** The host's own error string, if its body is JSON with one. Only ever stored, never sent to the browser. */
async function hostDetail(res) {
  try {
    const data = JSON.parse(await res.text());
    return data && typeof data === "object" && typeof data.error === "string" ? data.error : undefined;
  } catch {
    return undefined;
  }
}

/**
 * @param {object} o
 * @param {object} o.config        uploadCore.uploadsConfig(...)
 * @param {string} o.apiBase       the host's loopback origin (what ctx.api calls)
 * @param {number} [o.timeoutMs]
 * @param {object} o.idempotency   tools.idempotencyConfig(...): { header, prefix, separator }
 * @param {object} [o.page]        { appName, locale, texts }
 * @param {Function} o.rateLimit   ({ windowMs, max }) => middleware
 * @param {Function} [o.fetchImpl]
 * @param {Function} [o.onUpload]  (activity.buildUploadEntry input) per attempt with a valid ticket; may throw
 * @param {object} [o.logger]
 * @param {Function} [o.now]
 */
function createUploadRouter({ config, apiBase, timeoutMs = DEFAULT_TIMEOUT_MS, idempotency, page = {}, rateLimit, fetchImpl = fetch, onUpload, logger = console, now = Date.now }) {
  const router = express.Router();
  const limiter = rateLimit(RATE);

  /** A ticket this router will act on, with the host URL it points at; else null. */
  function readTicket(req) {
    const t = openTicket(config.key, req.get(TICKET_HEADER), Math.floor(now() / 1000));
    if (!t) return null;
    const url = typeof t.path === "string" && t.path.startsWith("/") ? hostUrl(t.path, apiBase) : null;
    const sane =
      url &&
      typeof t.tok === "string" &&
      t.tok &&
      METHODS.includes(t.method) &&
      typeof t.field === "string" &&
      Array.isArray(t.accept) &&
      Number.isInteger(t.max) &&
      t.max > 0 &&
      t.max <= config.maxBytes;
    return sane ? { ...t, url } : null;
  }

  const refuse = (res) => res.status(401).json({ error: CODES.BAD_LINK });

  router.use((req, res, next) => {
    res.set({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff" });
    next();
  });

  router.get("/", (req, res) => {
    // The page calls "info" and "file" relative to itself, so it must sit under "<path>/".
    if (!req.originalUrl.split("?")[0].endsWith("/")) return res.redirect(308, `${req.baseUrl}/`);
    const nonce = crypto.randomBytes(18).toString("base64url");
    res.set({ "Content-Security-Policy": csp(nonce), "X-Frame-Options": "DENY" });
    res.type("html").send(renderUploadPage({ ...page, nonce }));
  });

  router.post("/info", limiter, (req, res) => {
    const t = readTicket(req);
    if (!t) return refuse(res);
    return res.json({ label: t.label ?? null, accept: t.accept, maxBytes: t.max, expiresAt: new Date(t.exp * 1000).toISOString() });
  });

  router.post("/file", limiter, (req, res) => {
    const started = now();
    const t = readTicket(req);
    if (!t) return refuse(res);

    let mime;
    let bytes;
    // One row and one answer per attempt. The recorder owns its own errors.
    const finish = async (httpStatus, code, { status, detail } = {}) => {
      if (onUpload) {
        try {
          await onUpload({
            userId: t.uid,
            linkId: t.jti,
            method: t.method,
            path: t.path,
            mime,
            bytes,
            label: t.label ?? null,
            outcome: code ? "error" : "ok",
            code,
            status,
            detail,
            ip: req.ip,
            durationMs: now() - started,
          });
        } catch (err) {
          logger.error(`[mcp-upload] NOT RECORDED user=${t.uid}: ${err && err.name}`);
        }
      }
      return res.status(httpStatus).json(code ? { error: code } : { ok: true });
    };

    return express.raw({ type: () => true, limit: t.max })(req, res, async (parseErr) => {
      try {
        if (parseErr) {
          if (parseErr.type === "entity.too.large") return await finish(413, CODES.TOO_LARGE);
          return await finish(400, CODES.EMPTY);
        }
        if (!Buffer.isBuffer(req.body) || req.body.length === 0) return await finish(400, CODES.EMPTY);
        bytes = req.body.length;
        // A host body parser mounted before this router has already read the body, under its own limit.
        if (bytes > t.max) return await finish(413, CODES.TOO_LARGE);
        const detected = detectImage(req.body);
        if (detected) mime = detected;
        if (!detected || !t.accept.includes(detected) || !IMAGE_TYPES[detected]) return await finish(415, CODES.UNSUPPORTED);

        const headers = { Authorization: `Bearer ${t.tok}`, Accept: "application/json" };
        if (idempotency && idempotency.header) headers[idempotency.header] = uploadIdempotencyKey(idempotency, t.jti, req.body);
        const form = new FormData();
        for (const [k, v] of Object.entries(t.fields || {})) form.append(k, String(v));
        form.append(t.field, new Blob([req.body], { type: detected }), safeFileName(req.get(FILENAME_HEADER), detected));

        let hostRes;
        try {
          // A redirect is not followed: the token goes to the route the ticket names and nowhere else.
          hostRes = await fetchImpl(t.url, { method: t.method, headers, body: form, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
        } catch (err) {
          return await finish(504, CODES.NO_ANSWER, { detail: err && err.name });
        }
        if (hostRes.ok) return await finish(200, undefined, { status: hostRes.status });
        const [httpStatus, code] = HOST_FAILURES[hostRes.status] || [502, CODES.HOST_ERROR];
        return await finish(httpStatus, code, { status: hostRes.status, detail: await hostDetail(hostRes) });
      } catch (err) {
        logger.error(`[mcp-upload] request failed: ${err && err.name}`);
        if (!res.headersSent) res.status(500).json({ error: CODES.HOST_ERROR });
        return undefined;
      }
    });
  });

  return router;
}

module.exports = { createUploadRouter, CODES };
