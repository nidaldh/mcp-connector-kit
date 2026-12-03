"use strict";

/**
 * Pure OAuth 2.1 helpers: PKCE, redirect URI rules, token generation/hashing,
 * and the two discovery documents. No database, no HTTP (test/oauthCore.test.js).
 * The DB side is oauthStore.js; the HTTP side is oauthRouter.js.
 */

const crypto = require("crypto");

const DEFAULT_SCOPE = "mcp";
const CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const REFRESH_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days
// The access token is the host's own session token; this is only what the
// token response advertises. Hosts override it (oauth.accessTtlSeconds).
const ACCESS_TTL_SECONDS = 30 * 24 * 60 * 60;

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

/** RFC 7636 S256: BASE64URL(SHA256(verifier)) === challenge. Plain is refused. */
function verifyPkce(verifier, challenge) {
  if (typeof verifier !== "string" || typeof challenge !== "string") return false;
  // RFC 7636 §4.1: 43-128 chars of [A-Z a-z 0-9 - . _ ~]
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) return false;
  const computed = crypto.createHash("sha256").update(verifier).digest("base64url");
  const a = Buffer.from(computed);
  const b = Buffer.from(challenge);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isValidChallenge(challenge) {
  return typeof challenge === "string" && /^[A-Za-z0-9\-_]{43,128}$/.test(challenge);
}

/**
 * A registrable redirect URI: https anywhere, or http only on loopback (for
 * local MCP clients such as the inspector). No fragment, no credentials.
 */
function isAllowedRedirectUri(uri) {
  if (typeof uri !== "string" || uri.length > 2000) return false;
  let url;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (url.hash || url.username || url.password) return false;
  if (url.protocol === "https:") return true;
  if (url.protocol === "http:") {
    return ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  }
  return false;
}

/**
 * Normalises the optional `allowedRedirectHosts` option: null (any host the
 * rules above accept) or a frozen list of lowercase host names. Throws on
 * anything else, so a typo cannot silently mean "allow everyone".
 */
function normalizeAllowedRedirectHosts(value) {
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error("mcp-connector-kit: oauth.allowedRedirectHosts must be a non-empty array of host names");
  }
  return Object.freeze(
    value.map((h) => {
      if (typeof h !== "string" || !/^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)$/i.test(h.trim())) {
        throw new Error(`mcp-connector-kit: oauth.allowedRedirectHosts: not a host name: ${JSON.stringify(h)}`);
      }
      return h.trim().toLowerCase();
    }),
  );
}

/**
 * Whether a redirect URI's host is on the list (exact host name, any port;
 * null list: every host). Only meaningful for a URI isAllowedRedirectUri
 * accepted.
 */
function redirectHostAllowed(uri, allowedHosts) {
  if (!allowedHosts) return true;
  try {
    return allowedHosts.includes(new URL(uri).hostname.toLowerCase());
  } catch {
    return false;
  }
}

/**
 * Validates an RFC 7591 registration body; returns { ok, value } or { ok:false, error }.
 * With `allowedRedirectHosts` (normalised), every redirect URI must be on one of those hosts.
 */
function parseRegistration(body, { allowedRedirectHosts = null } = {}) {
  const b = body && typeof body === "object" ? body : {};
  const uris = b.redirect_uris;
  if (!Array.isArray(uris) || uris.length === 0 || uris.length > 10) {
    return { ok: false, error: "redirect_uris must be a non-empty array (max 10)." };
  }
  for (const uri of uris) {
    if (!isAllowedRedirectUri(uri) || !redirectHostAllowed(uri, allowedRedirectHosts)) {
      return { ok: false, error: `redirect_uri not allowed: ${String(uri).slice(0, 200)}` };
    }
  }
  const method = b.token_endpoint_auth_method;
  if (method != null && method !== "none") {
    // Public clients only: PKCE carries the proof, there is no client secret.
    return { ok: false, error: "Only token_endpoint_auth_method 'none' is supported." };
  }
  const name = typeof b.client_name === "string" ? b.client_name.trim().slice(0, 200) : null;
  return { ok: true, value: { redirect_uris: [...new Set(uris)], client_name: name || null } };
}

/** Exact string match against the registered list (OAuth 2.1 §2.3.1). */
function redirectUriMatches(registered, uri) {
  return Array.isArray(registered) && typeof uri === "string" && registered.includes(uri);
}

/**
 * Checks an authorization request against its (possibly missing) client.
 * - { ok: true }
 * - { ok: false, fatal } — fatal is "unknown_client" or "redirect_mismatch":
 *   client or redirect_uri is bad, so show an error page,
 *   never redirect (OAuth 2.1 §4.1.2.1, no open redirector).
 * - { ok: false, error, description } — redirect back with ?error=.
 */
function checkAuthorizeRequest(params, client, { allowedRedirectHosts = null } = {}) {
  const p = params || {};
  if (!client) return { ok: false, fatal: "unknown_client" };
  // A client registered before the host list was set (or changed) keeps its
  // row, so the list is checked here too, not only at registration.
  if (!redirectUriMatches(client.redirect_uris, p.redirect_uri) || !redirectHostAllowed(p.redirect_uri, allowedRedirectHosts)) {
    return { ok: false, fatal: "redirect_mismatch" };
  }
  if (p.response_type !== undefined && p.response_type !== "code") {
    return { ok: false, error: "unsupported_response_type", description: "Only response_type=code is supported." };
  }
  if (p.code_challenge_method !== "S256" || !isValidChallenge(p.code_challenge)) {
    return { ok: false, error: "invalid_request", description: "PKCE with code_challenge_method=S256 is required." };
  }
  return { ok: true };
}

/** Appends query params to a redirect URI, keeping any it already has. */
function buildRedirect(uri, params) {
  const url = new URL(uri);
  for (const [k, v] of Object.entries(params)) {
    if (v != null) url.searchParams.set(k, String(v));
  }
  return url.toString();
}

/**
 * The public origin the discovery documents advertise. The configured origin
 * wins (set it in production); otherwise derived from the request, which
 * behind a proxy needs X-Forwarded-Proto and Express `trust proxy`.
 */
function publicOrigin({ envOrigin, protocol, host }) {
  if (envOrigin) return String(envOrigin).replace(/\/+$/, "");
  return `${protocol}://${host}`;
}

function authorizationServerMetadata(origin, { scope = DEFAULT_SCOPE } = {}) {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    revocation_endpoint: `${origin}/oauth/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    revocation_endpoint_auth_methods_supported: ["none"],
    scopes_supported: [scope],
  };
}

function protectedResourceMetadata(origin, { scope = DEFAULT_SCOPE, resourceName, mcpPath = "/mcp" } = {}) {
  return {
    resource: `${origin}${mcpPath}`,
    authorization_servers: [origin],
    scopes_supported: [scope],
    bearer_methods_supported: ["header"],
    ...(resourceName ? { resource_name: resourceName } : {}),
  };
}

/** Headers that keep an HTML page out of any frame (clickjacking). */
const NO_FRAMING_HEADERS = Object.freeze({
  "Content-Security-Policy": "frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
});

// ---- "tokens valid after" (the optional tokensValidAfter hook) ---------------

const VALID_AFTER_MIN = 946_684_800; // 2000-01-01, in seconds
const VALID_AFTER_MAX = 32_503_680_000; // 3000-01-01, in seconds
const ISO_WITH_ZONE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

/**
 * What a host's tokensValidAfter returned, as epoch seconds, or null for "no
 * cut-off". Takes a Date, epoch SECONDS, or an ISO 8601 time with a zone.
 * Anything else throws: a number in milliseconds, a time without a zone or a
 * 0 would otherwise read as "refuse everyone" or "refuse no one", and a hook
 * that cannot be read must fail closed, not open.
 */
function validAfterSeconds(value) {
  if (value === null || value === undefined) return null;
  let seconds = NaN;
  if (value instanceof Date) seconds = value.getTime() / 1000;
  else if (typeof value === "number") seconds = value;
  else if (typeof value === "string" && ISO_WITH_ZONE_RE.test(value)) seconds = Date.parse(value) / 1000;
  if (!Number.isFinite(seconds) || seconds < VALID_AFTER_MIN || seconds > VALID_AFTER_MAX) {
    throw new Error("tokensValidAfter must return null, a Date, epoch seconds, or an ISO 8601 time with a zone");
  }
  return Math.floor(seconds);
}

/**
 * Whether a grant issued at `issuedAt` (epoch seconds) survives a cut-off.
 * The same second is refused: the grant may be the one the cut-off is for.
 */
function issuedAfter(issuedAt, validAfter) {
  if (validAfter === null || validAfter === undefined) return true;
  return typeof issuedAt === "number" && Number.isFinite(issuedAt) && issuedAt > validAfter;
}

module.exports = {
  VALID_AFTER_MIN,
  VALID_AFTER_MAX,
  ISO_WITH_ZONE_RE,
  validAfterSeconds,
  issuedAfter,
  NO_FRAMING_HEADERS,
  DEFAULT_SCOPE,
  CODE_TTL_MS,
  REFRESH_TTL_MS,
  ACCESS_TTL_SECONDS,
  randomToken,
  sha256Hex,
  verifyPkce,
  isValidChallenge,
  isAllowedRedirectUri,
  normalizeAllowedRedirectHosts,
  redirectHostAllowed,
  parseRegistration,
  redirectUriMatches,
  checkAuthorizeRequest,
  buildRedirect,
  publicOrigin,
  authorizationServerMetadata,
  protectedResourceMetadata,
};
