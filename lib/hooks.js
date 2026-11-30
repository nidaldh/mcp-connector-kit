"use strict";

/** The six functions a host gives the connector (README "Hooks"). */
const HOOKS = ["createSession", "verifyToken", "deleteSession", "isUserActive", "findSessionIdByToken", "checkLogin"];

function validateHooks(hooks) {
  const missing = HOOKS.filter((h) => !hooks || typeof hooks[h] !== "function");
  if (missing.length) throw new Error(`mcp-connector-kit: missing hook(s): ${missing.join(", ")}`);
  return hooks;
}

module.exports = { HOOKS, validateHooks };
