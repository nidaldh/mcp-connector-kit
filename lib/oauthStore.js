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

const { CODE_TTL_MS, REFRESH_TTL_MS, ACCESS_TTL_SECONDS, randomToken, sha256Hex, validAfterSeconds, issuedAfter } = require("./oauthCore");

/**
 * revokeUser ends the sessions of every row revoked within this window, not
 * only the rows it revoked itself: a retry after a host failure finds its
 * rows already revoked and must still end their sessions.
 */
const REVOKE_RETRY_WINDOW_SECONDS = 60 * 60;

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
 * @param {object} o.hooks  createSession, deleteSession, isUserActive, findSessionIdByToken, and optionally tokensValidAfter
 * @param {number} [o.codeTtlMs]
 * @param {number} [o.refreshTtlMs]
 * @param {number} [o.accessTtlSeconds]  what the token response advertises as expires_in
 * @param {string} [o.clientIdPrefix]
 * @param {object} [o.logger]  for clean-ups that must not fail the request
 */
function createOAuthStore({
  db,
  hooks,
  codeTtlMs = CODE_TTL_MS,
  refreshTtlMs = REFRESH_TTL_MS,
  accessTtlSeconds = ACCESS_TTL_SECONDS,
  clientIdPrefix = "mcp_",
  logger = console,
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
      "SELECT client_id, user_id, redirect_uri, code_challenge, scope, UNIX_TIMESTAMP(created_at) AS issued_at FROM oauth_codes WHERE code_hash = ?",
      [hash],
    );
    return rows[0] || null;
  }

  /**
   * Asks the host's optional tokensValidAfter hook whether a grant issued at
   * `issuedAt` (epoch seconds, the database's clock) is still good. True
   * without the hook. A hook that throws, or an answer that cannot be read,
   * throws: the caller answers server_error and keeps the token.
   */
  async function grantStillValid(userId, issuedAt) {
    if (typeof hooks.tokensValidAfter !== "function") return true;
    const validAfter = validAfterSeconds(await hooks.tokensValidAfter(String(userId)));
    return issuedAfter(Number(issuedAt), validAfter);
  }

  /** Runs a clean-up whose failure must not change the response. */
  async function bestEffort(what, fn) {
    try {
      await fn();
    } catch (err) {
      logger.error(`[oauth] ${what} failed:`, err.message);
    }
  }

  /**
   * A fresh host session (its token is the access token) plus a live refresh
   * token tied to it. The session's label names the connector ("MCP:
   * Claude"), so it shows up in the host's session list like any other login.
   * If the row cannot be written the session is removed again.
   */
  async function mintPair({ clientId, clientName, userId, scope, ip }) {
    const label = `MCP: ${clientName || clientId}`.slice(0, 255);
    const session = await hooks.createSession(userId, { label, ip });
    if (!session || !session.token || session.sessionId == null) {
      throw new Error("hooks.createSession must return { sessionId, token }");
    }
    const refresh = randomToken(32);
    const refreshHash = sha256Hex(refresh);
    try {
      await db.query(
        `INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, session_id, scope, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [refreshHash, clientId, String(userId), String(session.sessionId), scope || null, new Date(Date.now() + refreshTtlMs)],
      );
    } catch (err) {
      await bestEffort("removing an unused session", () => deleteSession(session.sessionId));
      throw err;
    }
    const tokens = {
      access_token: session.token,
      token_type: "Bearer",
      expires_in: accessTtlSeconds,
      refresh_token: refresh,
      scope: scope || undefined,
    };
    return { tokens, sessionId: session.sessionId, refreshHash };
  }

  /** Undoes a pair nobody has seen (its tokens were never returned). */
  async function discardPair(pair) {
    await bestEffort("removing an unused refresh token", () =>
      db.query("DELETE FROM oauth_refresh_tokens WHERE token_hash = ?", [pair.refreshHash]),
    );
    await bestEffort("removing an unused session", () => deleteSession(pair.sessionId));
  }

  async function issueTokens(args) {
    return (await mintPair(args)).tokens;
  }

  async function deleteSession(sessionId) {
    if (sessionId != null && sessionId !== "") await hooks.deleteSession(sessionId);
  }

  /** The single-use step of a rotation: true for exactly one caller. */
  async function claimRefreshToken(hash, clientId) {
    const [result] = await db.query(
      `UPDATE oauth_refresh_tokens SET revoked_at = NOW()
       WHERE token_hash = ? AND client_id = ? AND revoked_at IS NULL AND expires_at > NOW()`,
      [hash, clientId],
    );
    return result.affectedRows === 1;
  }

  /**
   * Rotates a refresh token. Returns new tokens, or null (→ invalid_grant).
   *
   * The host is asked first (isUserActive, then tokensValidAfter if it has
   * one): a refresh is refused once the host says the grant is over. Then the
   * new pair is minted and the old token is claimed last, so a hook
   * that throws (→ server_error) leaves the old token and its access token
   * working and the client can simply retry. Two concurrent rotations both
   * mint, only one claims, and the other discards its pair. The old session
   * goes after the commit, best effort: losing the new pair over it would be
   * the bug this order exists to avoid.
   */
  async function rotateRefreshToken({ refreshToken, clientId, clientName, ip }) {
    if (typeof refreshToken !== "string" || refreshToken.length > 200) return null;
    const hash = sha256Hex(refreshToken);
    const [rows] = await db.query(
      `SELECT user_id, session_id, scope, UNIX_TIMESTAMP(created_at) AS issued_at FROM oauth_refresh_tokens
       WHERE token_hash = ? AND client_id = ? AND revoked_at IS NULL AND expires_at > NOW()`,
      [hash, clientId],
    );
    const row = rows[0];
    if (!row) return null;

    // A deactivated user, or a grant from before the host's cut-off (a
    // password change), is a real answer, not a failure: the token goes.
    if (!(await hooks.isUserActive(row.user_id)) || !(await grantStillValid(row.user_id, row.issued_at))) {
      if (await claimRefreshToken(hash, clientId)) await deleteSession(row.session_id);
      return null;
    }

    const pair = await mintPair({ clientId, clientName, userId: row.user_id, scope: row.scope, ip });
    let won = false;
    try {
      won = await claimRefreshToken(hash, clientId);
    } finally {
      if (!won) await discardPair(pair);
    }
    if (!won) return null;
    await bestEffort("deleting the rotated session", () => deleteSession(row.session_id));
    return pair.tokens;
  }

  /**
   * RFC 7009: revokes a refresh token (and its session) or an access token.
   * An access token is revoked only if its session was minted for a
   * connector: a browser session is never ended here. Unknown tokens are not
   * an error.
   *
   * A host failure throws (→ 503, and the client retries), and every order
   * below is chosen so the retry finishes the job, even when the host did
   * the work and only the answer was lost. Both kinds revoke the row first,
   * so a rotation in flight loses its claim and discards its pair, then
   * delete the session. A refresh token is found by hash whether or not it
   * is already revoked, so the retry still ends its session. An access
   * token's ownership ignores revoked_at for the same reason.
   */
  async function revokeToken(token) {
    if (typeof token !== "string" || token.length === 0 || token.length > 4000) return;
    const hash = sha256Hex(token);
    const [rows] = await db.query("SELECT session_id FROM oauth_refresh_tokens WHERE token_hash = ?", [hash]);
    if (rows.length > 0) {
      await db.query("UPDATE oauth_refresh_tokens SET revoked_at = NOW() WHERE token_hash = ? AND revoked_at IS NULL", [hash]);
      await deleteSession(rows[0].session_id);
      return;
    }
    const sessionId = await hooks.findSessionIdByToken(token);
    if (sessionId == null || sessionId === "") return;
    const [ours] = await db.query("SELECT 1 FROM oauth_refresh_tokens WHERE session_id = ? LIMIT 1", [String(sessionId)]);
    if (ours.length === 0) return; // a browser session: never ended here
    await db.query("UPDATE oauth_refresh_tokens SET revoked_at = NOW() WHERE session_id = ? AND revoked_at IS NULL", [String(sessionId)]);
    await deleteSession(sessionId);
  }

  /**
   * Ends every connector grant of one user: unused codes, refresh tokens and
   * the sessions behind them (the access tokens). For the host to call on a
   * password change, a deactivation or "log out everywhere". Browser sessions
   * are the host's own and are not touched.
   *
   * Rows first, sessions second, like revokeToken: a rotation in flight then
   * loses its claim and discards its pair, and one that already won has its
   * new row revoked and its session ended here. A host failure throws, and
   * the retry finishes: the sessions of every row revoked in the last hour
   * are ended again (a no-op for one already gone).
   *
   * `deleteSessions: false` skips the deleteSession calls and leaves the
   * sessions in `sessionIds` to the caller: for a host that deletes its own
   * sessions anyway, or cannot take a call back while it is calling in.
   *
   * @returns {{refreshTokens: number, codes: number, sessionIds: string[], sessionsDeleted: boolean}}
   */
  async function revokeUser(userId, { deleteSessions = true } = {}) {
    const id = typeof userId === "number" ? String(userId) : userId;
    if (typeof id !== "string" || id.length === 0 || id.length > 64) throw new TypeError("revokeUser: userId must be a non-empty id of at most 64 characters");
    const [codes] = await db.query("UPDATE oauth_codes SET used_at = NOW() WHERE user_id = ? AND used_at IS NULL", [id]);
    const [tokens] = await db.query("UPDATE oauth_refresh_tokens SET revoked_at = NOW() WHERE user_id = ? AND revoked_at IS NULL", [id]);
    const [rows] = await db.query(
      `SELECT session_id FROM oauth_refresh_tokens
       WHERE user_id = ? AND session_id IS NOT NULL AND revoked_at >= NOW() - INTERVAL ? SECOND
       ORDER BY created_at, token_hash`,
      [id, REVOKE_RETRY_WINDOW_SECONDS],
    );
    const sessionIds = [...new Set(rows.map((r) => String(r.session_id)))];
    if (deleteSessions) for (const sessionId of sessionIds) await deleteSession(sessionId);
    return { refreshTokens: tokens.affectedRows || 0, codes: codes.affectedRows || 0, sessionIds, sessionsDeleted: Boolean(deleteSessions) };
  }

  /**
   * Deletes codes and refresh tokens nobody can use any more. Run it daily.
   * Returns how many rows went.
   *
   * A revoked row is the only proof that its session was minted for a
   * connector: without it /oauth/revoke takes the session for a browser one
   * and leaves it alone. Every writer of revoked_at also ends the session,
   * but the delete after a rotation is best effort, so before a revoked row
   * goes its session is deleted again (a no-op for a missing session). If the
   * host fails, this and the remaining revoked rows stay for the next run (one
   * timeout, not one per row). Expired rows go regardless.
   */
  async function purgeExpired({ keepRevokedDays = 7 } = {}) {
    const [codes] = await db.query(
      "DELETE FROM oauth_codes WHERE expires_at < NOW() - INTERVAL 1 DAY",
    );
    const [revoked] = await db.query(
      `SELECT token_hash, session_id FROM oauth_refresh_tokens
       WHERE revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL ? DAY`,
      [keepRevokedDays],
    );
    let refreshTokens = 0;
    let purged = 0;
    for (const row of revoked) {
      try {
        await deleteSession(row.session_id);
      } catch (err) {
        logger.error(`[oauth] ending a revoked session before purge failed; ${revoked.length - purged} revoked rows kept for the next run:`, err.message);
        break;
      }
      const [gone] = await db.query("DELETE FROM oauth_refresh_tokens WHERE token_hash = ?", [row.token_hash]);
      refreshTokens += gone.affectedRows || 0;
      purged++;
    }
    const [expired] = await db.query("DELETE FROM oauth_refresh_tokens WHERE expires_at < NOW()");
    refreshTokens += expired.affectedRows || 0;
    return { codes: codes.affectedRows || 0, refreshTokens };
  }

  return { registerClient, getClient, createCode, consumeCode, grantStillValid, issueTokens, rotateRefreshToken, revokeToken, revokeUser, purgeExpired };
}

module.exports = { createOAuthStore, REVOKE_RETRY_WINDOW_SECONDS };
