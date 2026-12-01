"use strict";

/**
 * mcp-connector-kit — one remote MCP connector (Claude custom connectors,
 * ChatGPT apps) for any Express app with server-side sessions.
 *
 *   const { createConnector, defineTool, READ, CREATE, UPDATE } = require("mcp-connector-kit");
 *   const connector = createConnector({ db, hooks, tools, server: { ... }, ... });
 *   app.use(connector.oauthRouter);          // at the root, before the 404 handler
 *   app.use("/mcp", connector.mcpRouter);
 *
 * See README.md for the six hooks and the rest of the options. A host that
 * is not a Node process runs this as a sidecar with createHttpHooks().
 */

const { createOAuthStore } = require("./lib/oauthStore");
const { createOAuthRouter } = require("./lib/oauthRouter");
const { createMcpRouter } = require("./lib/mcpRouter");
const { createActivityStore } = require("./lib/activityStore");
const activity = require("./lib/activity");
const protocol = require("./lib/protocol");
const core = require("./lib/oauthCore");
const tools = require("./lib/tools");
const loginPage = require("./lib/loginPage");
const { makeApi, toolError } = require("./lib/apiClient");
const { memoryRateLimit } = require("./lib/rateLimit");

const { HOOKS, OPTIONAL_HOOKS, validateHooks } = require("./lib/hooks");
const { createInternalRouter } = require("./lib/internalRouter");
const { createHttpHooks, SECRET_HEADER } = require("./lib/httpHooks");

/**
 * @param {object} config
 * @param {{query: Function}} config.db        mysql2-style pool
 * @param {object} config.hooks                the six host functions, plus the optional ones (README "Hooks")
 * @param {Array}  config.tools                built with defineTool()
 * @param {object} config.server               { name, title, version, instructions }
 * @param {string} [config.publicOrigin]       e.g. process.env.PUBLIC_API_ORIGIN; set it in production
 * @param {object} [config.oauth]              { scope, resourceName, accessTtlSeconds, refreshTtlMs, codeTtlMs }
 * @param {object} [config.loginPage]          { appName, locale, texts, identifierType, style, render }
 * @param {object} [config.api]                { base, timeoutMs, appName, messages }
 * @param {object} [config.idempotency]       { header, prefix, separator } for a write tool's automatic key
 * @param {object|false} [config.activity]     { resolveUserName, redact } or false to turn the log off
 * @param {Function} [config.rateLimit]        ({ windowMs, max }) => middleware
 * @param {string} [config.mcpPath]            where the host mounts mcpRouter (default "/mcp")
 * @param {object} [config.logger]             default console
 */
function createConnector(config) {
  const { db, hooks, server = {}, publicOrigin, oauth = {}, loginPage: page = {}, api = {}, mcpPath = "/mcp", logger = console } = config || {};
  if (!db || typeof db.query !== "function") throw new Error("mcp-connector-kit: db with query(sql, params) is required");
  validateHooks(hooks);
  tools.validateTools(config.tools);
  if (!server.name) throw new Error("mcp-connector-kit: server.name is required");

  const rateLimit = config.rateLimit || memoryRateLimit;
  const activityOn = config.activity !== false;
  const activityStore = activityOn ? createActivityStore({ db, resolveUserName: (config.activity || {}).resolveUserName, logger }) : null;
  const redaction = activityOn ? { ...activity.redactionConfig((config.activity || {}).redact), logger } : null;

  const store = createOAuthStore({
    db,
    hooks,
    codeTtlMs: oauth.codeTtlMs,
    refreshTtlMs: oauth.refreshTtlMs,
    accessTtlSeconds: oauth.accessTtlSeconds,
    logger,
  });

  const appName = page.appName || server.title || server.name;
  const instructions = [server.instructions, activityOn ? protocol.REASON_INSTRUCTION : null].filter(Boolean).join(" ") || undefined;

  const oauthRouter = createOAuthRouter({
    store,
    hooks,
    publicOrigin,
    scope: oauth.scope,
    resourceName: oauth.resourceName || server.title || server.name,
    mcpPath,
    loginPage: { ...page, appName },
    rateLimit,
    logger,
    onConnect: activityStore ? (c) => activityStore.recordSafe(activity.buildConnectEntry(c)) : undefined,
  });

  const mcpRouter = createMcpRouter({
    hooks,
    tools: config.tools,
    serverInfo: { name: server.name, ...(server.title ? { title: server.title } : {}), version: server.version || "1.0.0" },
    instructions,
    api: { appName, ...api },
    idempotency: config.idempotency,
    publicOrigin,
    mcpPath,
    realm: server.name,
    logger,
    onToolCall: async (call, who) => {
      logger.log(`[mcp] user=${who.userId} tools/call ${call.name} ${call.outcome} ${call.durationMs}ms`);
      if (activityStore) await activityStore.recordSafe(activity.buildToolCallEntry(call, who, redaction));
    },
  });

  // Built on first read, so a host that never mounts it gets no warning.
  let activityRouter;
  function getActivityRouter() {
    if (!activityStore) return null;
    if (activityRouter) return activityRouter;
    if (typeof hooks.authorizeActivityAccess === "function") {
      activityRouter = activityStore.guardedRouter({ authorize: (req) => hooks.authorizeActivityAccess(req) });
    } else {
      (logger.warn || logger.error).call(
        logger,
        "[mcp-activity] activityRouter has no access check of its own. Add hooks.authorizeActivityAccess (it will be required in the next major version); until then keep it behind your own admin guard.",
      );
      activityRouter = activityStore.router();
    }
    return activityRouter;
  }

  return {
    oauthRouter,
    mcpRouter,
    /**
     * The activity log as JSON; null when the log is off. With
     * hooks.authorizeActivityAccess it checks every request itself and pins a
     * non-admin to their own rows. Without it (deprecated) it is open, and
     * must be mounted behind the host's own admin guard.
     */
    get activityRouter() {
      return getActivityRouter();
    },
    activity: activityStore,
    store,
    /**
     * Ends every connector grant of one user (refresh tokens, unused codes
     * and their sessions). Call it on a password change, a deactivation and
     * "log out everywhere". Throws if the database or a hook fails: call again.
     */
    revokeUser: (userId, opts) => store.revokeUser(userId, opts),
    /**
     * For a host that is not this process: POST <mount>/revokeUser with the
     * hook secret (lib/internalRouter.js). Mount it on a path the reverse
     * proxy does not route.
     */
    internalRouter: (opts = {}) => createInternalRouter({ store, logger, ...opts }),
    /** Run daily: deletes expired codes and dead refresh tokens. */
    purgeExpired: (opts) => store.purgeExpired(opts),
  };
}

module.exports = {
  createConnector,
  HOOKS,
  OPTIONAL_HOOKS,
  validateHooks,
  createInternalRouter,
  createHttpHooks,
  SECRET_HEADER,
  defineTool: tools.defineTool,
  validateTools: tools.validateTools,
  READ: tools.READ,
  CREATE: tools.CREATE,
  UPDATE: tools.UPDATE,
  clean: tools.clean,
  idempotencyKey: tools.idempotencyKey,
  makeApi,
  toolError,
  memoryRateLimit,
  loginPage,
  oauthCore: core,
  protocol,
  activity,
  createOAuthStore,
  createOAuthRouter,
  createMcpRouter,
  createActivityStore,
};
