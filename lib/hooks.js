"use strict";

/** The six functions a host gives the connector (README "Hooks"). */
const HOOKS = ["createSession", "verifyToken", "deleteSession", "isUserActive", "findSessionIdByToken", "checkLogin"];

/**
 * Hooks a host may add. The connector works without them:
 *   tokensValidAfter(userId)      → null | Date | epoch seconds | ISO time with a zone.
 *                                   A refresh or a code exchange of a grant issued at or
 *                                   before it is refused (password change, logout everywhere).
 *   authorizeActivityAccess(req)  → who may read the activity log (activityStore.js).
 */
const OPTIONAL_HOOKS = ["tokensValidAfter", "authorizeActivityAccess"];

function validateHooks(hooks) {
  const missing = HOOKS.filter((h) => !hooks || typeof hooks[h] !== "function");
  if (missing.length) throw new Error(`mcp-connector-kit: missing hook(s): ${missing.join(", ")}`);
  const bad = OPTIONAL_HOOKS.filter((h) => hooks[h] !== undefined && hooks[h] !== null && typeof hooks[h] !== "function");
  if (bad.length) throw new Error(`mcp-connector-kit: optional hook(s) must be functions: ${bad.join(", ")}`);
  return hooks;
}

module.exports = { HOOKS, OPTIONAL_HOOKS, validateHooks };
