"use strict";

/**
 * OAuth 2.1 authorization server for the connector.
 *
 *   GET  /.well-known/oauth-authorization-server     RFC 8414 metadata
 *   GET  /.well-known/openid-configuration           same document (some clients probe it)
 *   GET  /.well-known/oauth-protected-resource[/mcp] RFC 9728 metadata
 *   POST /oauth/register    RFC 7591 dynamic client registration (public clients)
 *   GET  /oauth/authorize   the host's login page
 *   POST /oauth/authorize   hooks.checkLogin → code redirect
 *   POST /oauth/token       authorization_code (+PKCE) / refresh_token
 *   POST /oauth/revoke      RFC 7009 (503 when the host cannot be reached)
 *
 * Mount at the app root: MCP clients look the discovery documents up at fixed
 * paths on the MCP server's origin.
 */

const express = require("express");
const core = require("./oauthCore");
const { AUTH_FIELDS, texts, renderDefaultLoginPage, renderErrorPage } = require("./loginPage");

/**
 * @param {object} o
 * @param {object} o.store         createOAuthStore(...)
 * @param {object} o.hooks         needs checkLogin
 * @param {string} [o.publicOrigin]
 * @param {string} [o.scope]
 * @param {string} [o.resourceName]
 * @param {string} [o.mcpPath]
 * @param {object} [o.loginPage]   { appName, locale, texts, identifierType, style, render }
 * @param {Function} o.rateLimit   ({ windowMs, max }) => middleware
 * @param {string[]} [o.allowedRedirectHosts]  only these redirect hosts may register or authorize
 * @param {Function} [o.onConnect] async ({ userId, clientId, clientName, redirectUri, ip })
 * @param {object} [o.logger]
 */
function createOAuthRouter({ store, hooks, publicOrigin, scope = core.DEFAULT_SCOPE, resourceName, mcpPath = "/mcp", loginPage = {}, rateLimit, onConnect, allowedRedirectHosts, logger = console }) {
  const router = express.Router();
  const redirectPolicy = { allowedRedirectHosts: core.normalizeAllowedRedirectHosts(allowedRedirectHosts) };
  const form = express.urlencoded({ extended: false, limit: "20kb" });
  const json = express.json({ limit: "20kb" });
  const t = texts(loginPage.locale, loginPage.texts);
  const render = loginPage.render || renderDefaultLoginPage;

  function origin(req) {
    return core.publicOrigin({ envOrigin: publicOrigin, protocol: req.protocol, host: req.get("host") });
  }

  function noStore(res) {
    res.set("Cache-Control", "no-store");
    res.set("Pragma", "no-cache");
  }

  function oauthError(res, status, error, description) {
    noStore(res);
    return res.status(status).json({ error, error_description: description });
  }

  function errorPage(res, status, message) {
    return res.status(status).type("html").send(renderErrorPage(message, loginPage));
  }

  function pickAuthParams(source) {
    const out = {};
    for (const k of [...AUTH_FIELDS, "response_type"]) {
      const v = source && source[k];
      if (typeof v === "string" && v.length <= 2000) out[k] = v;
    }
    return out;
  }

  // ---- Discovery -----------------------------------------------------------

  const asMeta = (req, res) => res.json(core.authorizationServerMetadata(origin(req), { scope }));
  router.get("/.well-known/oauth-authorization-server", asMeta);
  router.get("/.well-known/openid-configuration", asMeta);
  router.get(["/.well-known/oauth-protected-resource", `/.well-known/oauth-protected-resource${mcpPath}`], (req, res) => {
    res.json(core.protectedResourceMetadata(origin(req), { scope, resourceName, mcpPath }));
  });

  // ---- Dynamic client registration ----------------------------------------

  router.post("/oauth/register", rateLimit({ windowMs: 60_000, max: 10 }), json, async (req, res) => {
    const parsed = core.parseRegistration(req.body, redirectPolicy);
    if (!parsed.ok) return oauthError(res, 400, "invalid_client_metadata", parsed.error);
    try {
      const client = await store.registerClient(parsed.value);
      noStore(res);
      return res.status(201).json({
        client_id: client.client_id,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        client_name: client.client_name || undefined,
        redirect_uris: client.redirect_uris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      });
    } catch (err) {
      logger.error("[oauth] register failed:", err.message);
      return oauthError(res, 500, "server_error", "Registration failed.");
    }
  });

  // ---- Authorization -------------------------------------------------------

  // The login page must never render inside someone else's frame: a framed
  // page can be dressed up (clickjacking) to make a signed-in user approve a
  // client. CSP for current browsers, X-Frame-Options for old ones.
  router.use("/oauth/authorize", (req, res, next) => {
    res.set(core.NO_FRAMING_HEADERS);
    next();
  });

  async function loadAndCheck(params) {
    const client = await store.getClient(params.client_id);
    return { client, check: core.checkAuthorizeRequest(params, client, redirectPolicy) };
  }

  function redirectWithError(res, params, error, description) {
    return res.redirect(302, core.buildRedirect(params.redirect_uri, { error, error_description: description, state: params.state }));
  }

  async function completeLogin(req, res, params, userId, client) {
    const code = await store.createCode({
      clientId: params.client_id,
      userId,
      redirectUri: params.redirect_uri,
      codeChallenge: params.code_challenge,
      scope: params.scope || scope,
    });
    logger.log(`[oauth] code issued user=${userId} client=${params.client_id}`);
    if (onConnect) {
      try {
        await onConnect({ userId, clientId: params.client_id, clientName: client && client.client_name, redirectUri: params.redirect_uri, ip: req.ip });
      } catch (err) {
        logger.error("[oauth] onConnect failed:", err.message);
      }
    }
    return res.redirect(302, core.buildRedirect(params.redirect_uri, { code, state: params.state, iss: origin(req) }));
  }

  function page(res, params, client, extra = {}) {
    noStore(res);
    return res.type("html").send(render({ params, clientName: client.client_name, options: loginPage, ...extra }));
  }

  router.get("/oauth/authorize", async (req, res) => {
    const params = pickAuthParams(req.query);
    try {
      const { client, check } = await loadAndCheck(params);
      if (check.fatal) return errorPage(res, 400, t.fatal[check.fatal]);
      if (!check.ok) return redirectWithError(res, params, check.error, check.description);
      return page(res, params, client);
    } catch (err) {
      logger.error("[oauth] authorize page failed:", err.message);
      return errorPage(res, 500, t.serverError);
    }
  });

  router.post("/oauth/authorize", rateLimit({ windowMs: 60_000, max: 10 }), form, async (req, res) => {
    const params = pickAuthParams(req.body);
    const body = req.body || {};
    let client;
    try {
      const loaded = await loadAndCheck(params);
      client = loaded.client;
      if (loaded.check.fatal) return errorPage(res, 400, t.fatal[loaded.check.fatal]);
      if (!loaded.check.ok) return redirectWithError(res, params, loaded.check.error, loaded.check.description);
    } catch (err) {
      logger.error("[oauth] authorize post failed:", err.message);
      return errorPage(res, 500, t.serverError);
    }

    const action = typeof body.action === "string" ? body.action : "password";
    // Everything the user typed, minus the OAuth fields, for the host to check.
    const fields = {};
    for (const [k, v] of Object.entries(body)) if (!AUTH_FIELDS.includes(k) && k !== "response_type" && typeof v === "string") fields[k] = v;

    let outcome;
    try {
      outcome = await hooks.checkLogin({ action, fields, ip: req.ip, req });
    } catch (err) {
      logger.error("[oauth] checkLogin failed:", err.message);
      return page(res, params, client, { error: t.serverError, step: fields.step, values: safeValues(fields) });
    }
    if (outcome && outcome.userId != null && outcome.userId !== "") {
      try {
        return await completeLogin(req, res, params, outcome.userId, client);
      } catch (err) {
        logger.error("[oauth] code issue failed:", err.message);
        return page(res, params, client, { error: t.serverError, values: safeValues(fields) });
      }
    }
    const o = outcome || {};
    return page(res, params, client, {
      step: o.step,
      error: o.error || (o.notice ? undefined : t.badLogin),
      notice: o.notice,
      values: { ...safeValues(fields), ...(o.values || {}) },
    });
  });

  // ---- Token ---------------------------------------------------------------

  router.post("/oauth/token", rateLimit({ windowMs: 60_000, max: 60 }), form, json, async (req, res) => {
    const b = req.body || {};
    try {
      const client = await store.getClient(b.client_id);
      if (!client) return oauthError(res, 401, "invalid_client", "Unknown client_id.");

      if (b.grant_type === "authorization_code") {
        const row = await store.consumeCode(b.code);
        if (!row) return oauthError(res, 400, "invalid_grant", "Code is invalid, expired or already used.");
        if (row.client_id !== client.client_id) return oauthError(res, 400, "invalid_grant", "Code was issued to another client.");
        if (b.redirect_uri !== undefined && b.redirect_uri !== row.redirect_uri) {
          return oauthError(res, 400, "invalid_grant", "redirect_uri does not match.");
        }
        if (!core.verifyPkce(b.code_verifier, row.code_challenge)) {
          return oauthError(res, 400, "invalid_grant", "PKCE verification failed.");
        }
        // A code from before the host's cut-off (a password change between the
        // login and the exchange) mints nothing.
        // (A store written to the 0.2 interface has no such check.)
        if (typeof store.grantStillValid === "function" && !(await store.grantStillValid(row.user_id, row.issued_at))) {
          return oauthError(res, 400, "invalid_grant", "Code was issued before the user's sessions were ended.");
        }
        const tokens = await store.issueTokens({ clientId: client.client_id, clientName: client.client_name, userId: row.user_id, scope: row.scope, ip: req.ip });
        noStore(res);
        return res.json(tokens);
      }

      if (b.grant_type === "refresh_token") {
        const tokens = await store.rotateRefreshToken({ refreshToken: b.refresh_token, clientId: client.client_id, clientName: client.client_name, ip: req.ip });
        if (!tokens) return oauthError(res, 400, "invalid_grant", "Refresh token is invalid, expired or revoked.");
        noStore(res);
        return res.json(tokens);
      }

      return oauthError(res, 400, "unsupported_grant_type", "Use authorization_code or refresh_token.");
    } catch (err) {
      logger.error("[oauth] token failed:", err.message);
      return oauthError(res, 500, "server_error", "Token request failed.");
    }
  });

  // RFC 7009 §2.2.1: on 503 the client must assume the token still exists
  // and retry. A swallowed failure would answer 200 for a session that is
  // still alive.
  router.post("/oauth/revoke", rateLimit({ windowMs: 60_000, max: 30 }), form, json, async (req, res) => {
    try {
      await store.revokeToken(req.body && req.body.token);
    } catch (err) {
      logger.error("[oauth] revoke failed:", err.message);
      res.set("Retry-After", "5");
      return oauthError(res, 503, "temporarily_unavailable", "Revocation failed; the token may still be valid. Try again.");
    }
    return res.sendStatus(200);
  });

  return router;
}

/** Values safe to echo back into the form: never a password or a code. */
function safeValues(fields) {
  const out = {};
  for (const [k, v] of Object.entries(fields)) {
    if (/pass|secret|code|otp|token/i.test(k)) continue;
    out[k] = v.slice(0, 200);
  }
  return out;
}

module.exports = { createOAuthRouter, safeValues };
