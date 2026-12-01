# Changelog

## 0.2.1 — 2026-12-01

Three small fixes from the 0.2.0 review.

- **`createHttpHooks`: a non-200 answer releases its socket at once.** The body was never read or cancelled, so undici held the socket until the timeout (15 s) aborted it. A host answering 500s under load piled sockets up. The body is now cancelled before the call throws (or destroyed, for a Node stream from a custom `fetchImpl`).
- **`createHttpHooks`: `checkLogin` returning `null`, `false` or `[]` is a bad login, not a server error.** These read as `{}` (an empty outcome), the same as a Node `checkLogin` returning `null`: the login page shows "wrong name or password" instead of the server-error message. The envelope is still required: a missing `result` still fails.
- **`purgeExpired` ends an aged revoked row's session before deleting the row.** A revoked row is the only proof that its session was minted for a connector. If the best-effort delete of the old session failed during a rotation, the purge after `keepRevokedDays` used to forget the row, and `/oauth/revoke` then took that still-live access token for a browser session and left it alone. `purgeExpired` now calls `deleteSession` for each revoked row it is about to delete (usually a no-op: the session is already gone). If the host fails, the purge stops there: that row and the remaining revoked rows stay for the next run (one hook timeout, not one per row), and the purge does not throw. A host whose `deleteSession` keeps failing for one id holds back the revoked-row purge until those rows expire. Expired rows still go regardless (README, known limits). **`purgeExpired` now calls the `deleteSession` hook**, which relies on 0.2.0's rule that a missing session is a no-op, not an error. It also assumes the host never reuses a session id: the call can come days after the revoke, and a reused id would end an unrelated session.
- `examples/sidecar/package.json` pins `#v0.2.1`. `package-lock.json` now carries the package version (it still said 0.1.0).

No new SQL. No new dependencies. Hook signatures and tables unchanged.

## 0.2.0 — 2026-12-01

Non-Node hosts (PHP and others) can use the kit as a sidecar, and a host hook that fails mid-operation no longer burns a refresh token or drops a revocation.

### Sidecar

- `createHttpHooks({ base, secret, timeoutMs })` returns the six hooks as HTTP calls: `POST <base>/<hookName>` with an `X-MCP-Hook-Secret` header and a JSON body of named arguments; the host answers `200 {"result": ...}`. Every result is validated and a malformed one throws (fail closed). No redirects are followed; errors never carry the secret or a token. Empty arrays and nulls from PHP's `json_encode` are read as "not given", and `false` or `[]` from `verifyToken`/`findSessionIdByToken` mean "no session". Every documented argument key is always sent (null when unknown); ids arrive as strings.
- `examples/php/McpHooks.php`: framework-free host side of that contract (`hash_equals` secret check, dispatch, envelope). `test/php.test.js` runs it under `php -S` (skipped without php).
- `examples/sidecar/`: a ready-to-copy sidecar (`server.js`, `tools.js`, `package.json`). It refuses to start without `HOST_API_BASE`, so `ctx.api` never calls the sidecar itself. Its pool runs in UTC (`timezone: "Z"` plus `SET time_zone = '+00:00'` per connection): the store writes expiry times from JS Dates and compares them with `NOW()`, so a sidecar and a MySQL server in different time zones would expire every authorization code on arrival.
- **Behaviour change:** when `verifyToken` throws, `POST /mcp` now answers `503` with `Retry-After: 5` and no `WWW-Authenticate`, instead of `401`. A host outage no longer tells clients their token is dead. A hook that returns `null` still gets `401`. **Check your `verifyToken`: for a bad, expired or unknown token it must return `null`, never throw.** A host that throws for a bad token now loops on 503 and the client is never told to reconnect.
- `HOOKS` and `validateHooks` moved to `lib/hooks.js` (still exported from the root). New exports: `createHttpHooks`, `SECRET_HEADER`.

### Host failures during rotation and revocation

A host hook that fails mid-operation (host deploying, PHP-FPM busy behind `createHttpHooks`, a wrong hook secret) no longer burns a refresh token or turns a revocation into a silent no-op.

- **Refresh rotation:** the token is checked with the guard's own predicates, then `isUserActive` and the new pair (`createSession` + row) run *before* the guarded `UPDATE` that revokes the old token, which stays the single-use commit point. A hook that throws gives `500 server_error` (never `invalid_grant`) and leaves the old refresh token and its access token working, so the client just retries. Of two concurrent rotations exactly one wins; the loser deletes its new row and session. The old session is deleted after the commit, best effort (a failure is logged, the client still gets its new pair).
- **Behaviour change — `/oauth/revoke`:** a hook or database failure now answers `503 temporarily_unavailable` with `Retry-After: 5` (RFC 7009 §2.2.1) instead of `200`. Each path is ordered so the retry finishes the job even when the host did the work and only its answer was lost: both kinds mark the refresh row revoked first and delete the session second, so a rotation running at the same moment loses its claim and discards its pair; a refresh token is found by hash whether or not it is already revoked, and an access token's ownership is matched the same way, so the retry still ends the session. **Check your `findSessionIdByToken`: for a bad or unknown token it must return `null`, never throw,** or revoking garbage now loops on 503.
- `deleteSession` may be called twice for the same id after a retry: a missing session must be a no-op, not an error.
- `createOAuthStore` takes an optional `logger` (default `console`); `createConnector` passes its own.
- `test/flow.dbtest.js` has a second test that swaps each hook for a throwing one.

No new SQL. No new dependencies. Hook signatures and tables unchanged.

## 0.1.0 — 2026-11-30

First version, extracted from the connector in `atad_backoffice` (main at cb94622).

- `createConnector({ db, hooks, tools, server, ... })` returns the OAuth router, the MCP router, the activity router and `purgeExpired`.
- The six hooks replace the direct calls into Atad's `sessionService`, `users` table and login code.
- New over the Atad version: `purgeExpired()` for codes and dead refresh tokens; `ctx.api` refuses a path that leaves the loopback origin; default login page in Arabic or English with a pluggable `render`; `user_id`/`session_id` columns are varchar so any id type fits; `test/flow.dbtest.js` covers the full flow on a real database.
- SQL: `sql/001_oauth.sql`, `sql/002_activity_log.sql` (the activity table already includes `reason`).
