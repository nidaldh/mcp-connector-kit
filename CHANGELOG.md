# Changelog

## 0.2.0 — 2026-11-30

Non-Node hosts (PHP and others) can use the kit as a sidecar.

- `createHttpHooks({ base, secret, timeoutMs })` returns the six hooks as HTTP calls: `POST <base>/<hookName>` with an `X-MCP-Hook-Secret` header and a JSON body of named arguments; the host answers `200 {"result": ...}`. Every result is validated and a malformed one throws (fail closed). No redirects are followed; errors never carry the secret or a token. Empty arrays and nulls from PHP's `json_encode` are read as "not given", and `false` or `[]` from `verifyToken`/`findSessionIdByToken` mean "no session". Every documented argument key is always sent (null when unknown); ids arrive as strings.
- `examples/php/McpHooks.php`: framework-free host side of that contract (`hash_equals` secret check, dispatch, envelope). `test/php.test.js` runs it under `php -S` (skipped without php).
- `examples/sidecar/`: a ready-to-copy sidecar (`server.js`, `tools.js`, `package.json`). It refuses to start without `HOST_API_BASE`, so `ctx.api` never calls the sidecar itself. Its pool runs in UTC (`timezone: "Z"` plus `SET time_zone = '+00:00'` per connection): the store writes expiry times from JS Dates and compares them with `NOW()`, so a sidecar and a MySQL server in different time zones would expire every authorization code on arrival.
- **Behaviour change:** when `verifyToken` throws, `POST /mcp` now answers `503` with `Retry-After: 5` and no `WWW-Authenticate`, instead of `401`. A host outage no longer tells clients their token is dead. A hook that returns `null` still gets `401`. **Check your `verifyToken`: for a bad, expired or unknown token it must return `null`, never throw.** A host that throws for a bad token now loops on 503 and the client is never told to reconnect.
- `HOOKS` and `validateHooks` moved to `lib/hooks.js` (still exported from the root). New exports: `createHttpHooks`, `SECRET_HEADER`.
- No new SQL. No new dependencies.

## 0.1.0 — 2026-11-30

First version, extracted from the connector in `atad_backoffice` (main at cb94622).

- `createConnector({ db, hooks, tools, server, ... })` returns the OAuth router, the MCP router, the activity router and `purgeExpired`.
- The six hooks replace the direct calls into Atad's `sessionService`, `users` table and login code.
- New over the Atad version: `purgeExpired()` for codes and dead refresh tokens; `ctx.api` refuses a path that leaves the loopback origin; default login page in Arabic or English with a pluggable `render`; `user_id`/`session_id` columns are varchar so any id type fits; `test/flow.dbtest.js` covers the full flow on a real database.
- SQL: `sql/001_oauth.sql`, `sql/002_activity_log.sql` (the activity table already includes `reason`).
