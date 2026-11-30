"use strict";

/**
 * Database side of the OAuth server (tables in sql/001_oauth.sql). Pure rules
 * live in oauthCore.js. Every single-use step (code exchange, refresh
 * rotation) is a guarded UPDATE whose affectedRows decides the winner, so two
 * concurrent requests can never both redeem the same code or refresh token.
 *
 * `db` is anything with a mysql2-style promise `query(sql, params)` that
 * resolves to `[rows]` for a SELECT and `[{ affectedRows }]` for a write
 * (a mysql2 pool is exactly that). Only SHA-256 hashes of codes and refresh
 * tokens are stored.
 *
 * Sessions belong to the host: the access token is the host's own session
 * token, made and removed through the hooks.
 */

const { CODE_TTL_MS, REFRESH_TTL_MS, ACCESS_TTL_SECONDS, randomToken, sha256Hex } = require("./oauthCore");

function parseUris(value) {
  if (Array.isArray(value)) return value;
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/**
 * @param {object} o
 * @param {{query: Function}} o.db
 * @param {object} o.hooks  createSession, deleteSession, isUserActive, findSessionIdByToken
 * @param {number} [o.codeTtlMs]
 * @param {number} [o.refreshTtlMs]
 * @param {number} [o.accessTtlSeconds]  what the token response advertises as expires_in
 * @param {string} [o.clientIdPrefix]
 */
function createOAuthStore({
  db,
  hooks,
  codeTtlMs = CODE_TTL_MS,
  refreshTtlMs = REFRESH_TTL_MS,
  accessTtlSeconds = ACCESS_TTL_SECONDS,
  clientIdPrefix = "mcp_",
}) {
  async function registerClient({ redirect_uris, client_name }) {
    const clientId = `${clientIdPrefix}${randomToken(18)}`;
    await db.query("INSERT INTO oauth_clients (client_id, client_name, redirect_uris) VALUES (?, ?, ?)", [
      clientId,
      client_name,
      JSON.stringify(redirect_uris),
    ]);
    return { client_id: clientId, client_name, redirect_uris };
  }

  async function getClient(clientId) {
    if (typeof clientId !== "string" || clientId.length > 64) return null;
    const [rows] = await db.query("SELECT client_id, client_name, redirect_uris FROM oauth_clients WHERE client_id = ?", [clientId]);
    if (rows.length === 0) return null;
    return { ...rows[0], redirect_uris: parseUris(rows[0].redirect_uris) };
  }

  async function createCode({ clientId, userId, redirectUri, codeChallenge, scope }) {
    const code = randomToken(32);
    await db.query(
      `INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [sha256Hex(code), clientId, String(userId), redirectUri, codeChallenge, scope || null, new Date(Date.now() + codeTtlMs)],
    );
    return code;
  }

  /**
   * Marks a code used and returns its row, or null if it is unknown, expired
   * or already used. The caller still checks client, redirect_uri and PKCE: a
   * code that fails those is burnt anyway, which is the safe direction.
   */
  async function consumeCode(code) {
    if (typeof code !== "string" || code.length > 200) return null;
    const hash = sha256Hex(code);
    const [result] = await db.query(
      "UPDATE oauth_codes SET used_at = NOW() WHERE code_hash = ? AND used_at IS NULL AND expires_at > NOW()",
      [hash],
    );
    if (result.affectedRows !== 1) return null;
    const [rows] = await db.query(
      "SELECT client_id, user_id, redirect_uri, code_challenge, scope FROM oauth_codes WHERE code_hash = ?",
      [hash],
    );
    return rows[0] || null;
  }

  /**
   * A fresh host session (its token is the access token) plus a refresh token
   * tied to it. The session's label names the connector ("MCP: Claude"), so
   * it shows up in the host's session list like any other login.
   */
  async function issueTokens({ clientId, clientName, userId, scope, ip }) {
    const label = `MCP: ${clientName || clientId}`.slice(0, 255);
    const session = await hooks.createSession(userId, { label, ip });
    if (!session || !session.token || session.sessionId == null) {
      throw new Error("hooks.createSession must return { sessionId, token }");
    }
    const refresh = randomToken(32);
    await db.query(
      `INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, session_id, scope, expires_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [sha256Hex(refresh), clientId, String(userId), String(session.sessionId), scope || null, new Date(Date.now() + refreshTtlMs)],
    );
    return {
      access_token: session.token,
      token_type: "Bearer",
      expires_in: accessTtlSeconds,
      refresh_token: refresh,
      scope: scope || undefined,
    };
  }

  async function deleteSession(sessionId) {
    if (sessionId != null && sessionId !== "") await hooks.deleteSession(sessionId);
  }

  /** Rotates a refresh token. Returns new tokens, or null (→ invalid_grant). */
  async function rotateRefreshToken({ refreshToken, clientId, clientName, ip }) {
    if (typeof refreshToken !== "string" || refreshToken.length > 200) return null;
    const hash = sha256Hex(refreshToken);
    const [result] = await db.query(
      `UPDATE oauth_refresh_tokens SET revoked_at = NOW()
       WHERE token_hash = ? AND client_id = ? AND revoked_at IS NULL AND expires_at > NOW()`,
      [hash, clientId],
    );
    if (result.affectedRows !== 1) return null;
    const [rows] = await db.query("SELECT user_id, session_id, scope FROM oauth_refresh_tokens WHERE token_hash = ?", [hash]);
    const row = rows[0];
    if (!row) return null;
    await deleteSession(row.session_id);
    if (!(await hooks.isUserActive(row.user_id))) return null;
    return issueTokens({ clientId, clientName, userId: row.user_id, scope: row.scope, ip });
  }

  /**
   * RFC 7009: revokes a refresh token (and its session) or an access token.
   * An access token is revoked only if its session was minted for a
   * connector: a browser session is never ended here. Unknown tokens are not
   * an error.
   */
  async function revokeToken(token) {
    if (typeof token !== "string" || token.length === 0 || token.length > 4000) return;
    const hash = sha256Hex(token);
    const [rows] = await db.query("SELECT session_id FROM oauth_refresh_tokens WHERE token_hash = ? AND revoked_at IS NULL", [hash]);
    if (rows.length > 0) {
      await db.query("UPDATE oauth_refresh_tokens SET revoked_at = NOW() WHERE token_hash = ?", [hash]);
      await deleteSession(rows[0].session_id);
      return;
    }
    let sessionId = null;
    try {
      sessionId = await hooks.findSessionIdByToken(token);
    } catch {
      return; // not ours or invalid
    }
    if (sessionId == null || sessionId === "") return;
    const [result] = await db.query(
      "UPDATE oauth_refresh_tokens SET revoked_at = NOW() WHERE session_id = ? AND revoked_at IS NULL",
      [String(sessionId)],
    );
    if (result.affectedRows > 0) await deleteSession(sessionId);
  }

  /**
   * Deletes codes and refresh tokens nobody can use any more. Run it daily.
   * Returns how many rows went.
   */
  async function purgeExpired({ keepRevokedDays = 7 } = {}) {
    const [codes] = await db.query(
      "DELETE FROM oauth_codes WHERE expires_at < NOW() - INTERVAL 1 DAY",
    );
    const [tokens] = await db.query(
      `DELETE FROM oauth_refresh_tokens
       WHERE expires_at < NOW() OR (revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL ? DAY)`,
      [keepRevokedDays],
    );
    return { codes: codes.affectedRows || 0, refreshTokens: tokens.affectedRows || 0 };
  }

  return { registerClient, getClient, createCode, consumeCode, issueTokens, rotateRefreshToken, revokeToken, purgeExpired };
}

module.exports = { createOAuthStore };
