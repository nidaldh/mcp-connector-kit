# Changelog

## Unreleased

A host hook that fails mid-operation (host deploying, PHP-FPM busy behind `createHttpHooks`, a wrong hook secret) no longer burns a refresh token or turns a revocation into a silent no-op.

- **Refresh rotation:** the token is checked with the guard's own predicates, then `isUserActive` and the new pair (`createSession` + row) run *before* the guarded `UPDATE` that revokes the old token, which stays the single-use commit point. A hook that throws gives `500 server_error` (never `invalid_grant`) and leaves the old refresh token and its access token working, so the client just retries. Of two concurrent rotations exactly one wins; the loser deletes its new row and session. The old session is deleted after the commit, best effort (a failure is logged, the client still gets its new pair).
- **Behaviour change — `/oauth/revoke`:** a hook or database failure now answers `503 temporarily_unavailable` with `Retry-After: 5` (RFC 7009 §2.2.1) instead of `200`. Each path is ordered so the retry finishes the job even when the host did the work and only its answer was lost: a refresh token's session is deleted before its row is marked revoked (the retry finds the row by hash); an access token's refresh rows are revoked before its session is deleted, and ownership is matched whether or not the row is already revoked. **Check your `findSessionIdByToken`: for a bad or unknown token it must return `null`, never throw,** or revoking garbage now loops on 503.
- `deleteSession` may be called twice for the same id after a retry: a missing session must be a no-op, not an error.
- `createOAuthStore` takes an optional `logger` (default `console`); `createConnector` passes its own.
- `test/flow.dbtest.js` has a second test that swaps each hook for a throwing one.
- No new SQL. No new dependencies. Hook signatures and tables unchanged.

## 0.1.0 — 2026-11-30

First version, extracted from the connector in `atad_backoffice` (main at cb94622).

- `createConnector({ db, hooks, tools, server, ... })` returns the OAuth router, the MCP router, the activity router and `purgeExpired`.
- The six hooks replace the direct calls into Atad's `sessionService`, `users` table and login code.
- New over the Atad version: `purgeExpired()` for codes and dead refresh tokens; `ctx.api` refuses a path that leaves the loopback origin; default login page in Arabic or English with a pluggable `render`; `user_id`/`session_id` columns are varchar so any id type fits; `test/flow.dbtest.js` covers the full flow on a real database.
- SQL: `sql/001_oauth.sql`, `sql/002_activity_log.sql` (the activity table already includes `reason`).
