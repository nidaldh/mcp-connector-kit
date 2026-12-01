"use strict";

/**
 * mcp-connector-kit as a sidecar for a host app that is not Node (PHP, say).
 *
 *   client ──> reverse proxy ──> /mcp, /oauth/*, /.well-known/*  ──> this process
 *                           ├──> /internal/mcp-hooks/*           ──> BLOCKED (404)
 *                           └──> everything else                 ──> the host app
 *
 *   this process ──> host /internal/mcp-hooks/<hook>  (createHttpHooks, shared secret)
 *   this process ──> host /api/...                    (ctx.api, the user's Bearer token)
 *   this process ──> the host's MySQL database        (oauth_* and mcp_activity_log only)
 *   host ──> this process /internal/mcp/revokeUser    (password change, deactivation; shared secret)
 *
 * Environment (all required, nothing defaults to this process's own port):
 *   PUBLIC_API_ORIGIN  https://api.example.com  (what clients see)
 *   HOST_API_BASE      http://127.0.0.1:8000    (the host app, as this process reaches it)
 *   MCP_HOOKS_BASE     http://127.0.0.1:8000/internal/mcp-hooks
 *   MCP_HOOK_SECRET    32+ random characters, the same value the host checks
 *   DATABASE_URL       mysql://user:pass@127.0.0.1:3306/app
 *   PORT               default 3100; BIND default 127.0.0.1 (0.0.0.0 in a container)
 *
 * Two network rules this file cannot enforce:
 *   - The proxy must block /internal/*: with the secret, /internal/mcp-hooks/*
 *     on the host mints a session for any user, and /internal/mcp/* here logs
 *     any user out of their connectors.
 *   - This port must be reachable from the proxy only. "trust proxy" takes the
 *     client IP from X-Forwarded-For, so a client that reaches the port
 *     directly picks its own IP (login rate limit, the ip the host sees).
 */

const express = require("express");
const mysql = require("mysql2/promise");
const { createConnector, createHttpHooks } = require("mcp-connector-kit");
const tools = require("./tools");

function env(name) {
  const value = process.env[name];
  if (!value) {
    console.error(`[mcp-sidecar] missing ${name}`);
    process.exit(1);
  }
  return value;
}

const hostApiBase = env("HOST_API_BASE");
const hookSecret = env("MCP_HOOK_SECRET");
// UTC on both sides. The kit writes expiry times from JS Dates and compares
// them with MySQL's NOW(). If this process and the MySQL session disagree on
// the time zone (a UTC container against a server set to local time), every
// 5-minute authorization code is already expired when it is written and no
// one can connect. `timezone: "Z"` makes mysql2 send Dates as UTC; the SET
// makes NOW() UTC for this connection only (the host app's own connections
// keep their setting).
const db = mysql.createPool({ uri: env("DATABASE_URL"), timezone: "Z" });
db.on("connection", (conn) => conn.query("SET time_zone = '+00:00'"));

const connector = createConnector({
  db,
  // Add `optional: ["tokensValidAfter", "authorizeActivityAccess"]` once the
  // host serves those hooks (README). Asking for one it does not serve fails
  // every refresh, or every read of the activity log.
  hooks: createHttpHooks({ base: env("MCP_HOOKS_BASE"), secret: hookSecret }),
  tools,
  server: {
    name: "my-app",
    title: "My App",
    version: "1.0.0",
    instructions: "What the app is, the currency, the time zone, the language to answer in.",
  },
  publicOrigin: env("PUBLIC_API_ORIGIN"),
  oauth: { scope: "my-app" },
  // Without this, ctx.api would call http://127.0.0.1:$PORT, which is this process.
  api: { base: hostApiBase, appName: "My App" },
  loginPage: { appName: "My App", locale: "ar" },
  // The activity log lands in mcp_activity_log in the host's database; the
  // host's own admin screen reads that table. resolveUserName can read the
  // host's users table, e.g.:
  // activity: { resolveUserName: async (id) => (await db.query("SELECT name FROM users WHERE id = ?", [id]))[0][0]?.name },
});

const app = express();
app.set("trust proxy", 1);
app.use(connector.oauthRouter);
app.use("/mcp", connector.mcpRouter);
// The host calls POST /internal/mcp/revokeUser {"userId": "..."} with the hook
// secret on a password change, a deactivation and "log out everywhere".
app.use("/internal/mcp", connector.internalRouter({ secret: hookSecret }));
// The log can be served from here too, but only with the authorizeActivityAccess
// hook (optional: [...] above): without it, reading activityRouter throws.
// app.use("/mcp-activity", connector.activityRouter);
app.get("/healthz", (_req, res) => res.json({ ok: true }));

const port = parseInt(process.env.PORT || "3100", 10);
app.listen(port, process.env.BIND || "127.0.0.1", () => console.log(`[mcp-sidecar] listening on ${port}`));

setInterval(() => connector.purgeExpired().catch((err) => console.error("[mcp-sidecar] purge failed:", err.message)), 24 * 60 * 60 * 1000);
