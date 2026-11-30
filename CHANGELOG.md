# Changelog

## 0.1.0 — 2026-11-30

First version, extracted from the connector in `atad_backoffice` (main at cb94622).

- `createConnector({ db, hooks, tools, server, ... })` returns the OAuth router, the MCP router, the activity router and `purgeExpired`.
- The six hooks replace the direct calls into Atad's `sessionService`, `users` table and login code.
- New over the Atad version: `purgeExpired()` for codes and dead refresh tokens; `ctx.api` refuses a path that leaves the loopback origin; default login page in Arabic or English with a pluggable `render`; `user_id`/`session_id` columns are varchar so any id type fits; `test/flow.dbtest.js` covers the full flow on a real database.
- SQL: `sql/001_oauth.sql`, `sql/002_activity_log.sql` (the activity table already includes `reason`).
