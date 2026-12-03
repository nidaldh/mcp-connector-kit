# Changelog

## 1.1.0 — 2026-12-03

Two additive features; **no SQL file**. A host that sets neither new option changes nothing.

### Upload links

A way for a user's image to reach the host. A host that does not set `uploads` keeps activity rows that are byte-for-byte what 1.0.0 wrote.

A model can see an image attached to the conversation but cannot pass its bytes to a tool, so a tool hands out a short-lived link and the bytes arrive on their own road.

- **`createConnector({ uploads: { secret, path, maxBytes, ttlSeconds, texts } })`.** `secret` is required (32+ characters) and turns the feature on; bad values throw at startup. Defaults: path `/mcp-upload`, 10 MB (at most 25 MB), 600 seconds (30 to 3600).
- **`ctx.uploadLink({ path, method, query, field, fields, label, accept, maxBytes, ttlSeconds })`** returns `{ id, url, expiresAt, direct }` without a network call. `path` follows the `ctx.api` rule (it cannot leave the API origin); `maxBytes` and `ttlSeconds` can only lower the connector's limits. Without `uploads` it throws an error that says how to turn it on.
- **`connector.uploadRouter`** (null without `uploads`): mount it at `uploads.path`, publicly routed. It serves one static upload page (text in `loginPage.locale`) and a receiver that takes the raw image, checks the type by magic bytes (JPEG, PNG, WebP; GIF when a link asks), and forwards it to the host route as `multipart/form-data` over loopback with the user's own token. Nothing of the host's answer is returned to the browser.
- **The link is a stateless ticket** (`mcpu1.…`): AES-256-GCM, keyed from `uploads.secret`, holding the user's token and the one route. It travels in the URL fragment, never in a request line. It is not single-use: each forward carries an idempotency key derived from the link **and the file**, so the host route must replace rather than append, or honour the key.
- **Activity log.** New event `upload`: one row per attempt that had a valid ticket (user, route, type, size, ip, `link_id`; never the file or its name). With `uploads` on, every ticket-shaped string is removed from the arguments, reason, result and error of every row before it is stored, whether or not `activity.redact` is set. `?event=upload` filters the listing.
- New exports: `createUploadRouter`, `uploadCore`.
- Not included: files other than images, ChatGPT's `openai/fileParams`, image content in tool results. See README "رفع الصور" and "حدود معروفة".

### `oauth.allowedRedirectHosts`

- **`oauth.allowedRedirectHosts`**: an optional list of host names (`["claude.ai", "chatgpt.com"]`). When set, `POST /oauth/register` refuses any redirect URI on another host (400 `invalid_client_metadata`, nothing stored), and `/oauth/authorize` refuses one too (the error page, never a redirect), so a client registered before the list was set can no longer start a sign-in. **Grants it already holds are not touched**: a refresh token issued earlier keeps working until it expires or is revoked (`connector.revokeUser`). Hosts match exactly, any port, no subdomains; `localhost` must be listed to keep local clients such as the Inspector. An empty list, or an entry that is not a bare host name, throws at startup.
- Why: dynamic registration is open to anyone, so without a list an attacker can register a client with their own redirect URI and send a user a real sign-in link on the host's domain. The login page shows the redirect host, but a user who signs in anyway hands the attacker a session. Found in a security audit of a host app.

## 1.0.0 — 2026-12-01

Five gaps found by a Laravel host running the kit as a sidecar. Four are additive. The fifth is the reason for the major version.

### Breaking: the activity router needs `authorizeActivityAccess`

- **`connector.activityRouter` no longer exists without the `authorizeActivityAccess` hook.** Reading it without the hook throws at startup; there is no open router any more. In 0.x it had no access check and relied on the host mounting it behind its own guard, which a sidecar could not do.
- **`connector.activity.router()` now takes `{ authorize }` and throws without it.** The 0.x call with no arguments built the open router.
- **Migration:** add the hook to `hooks` (it can be the check your admin guard already does), then mount `connector.activityRouter` as before. A host that does not mount the router changes nothing: recording, `connector.activity.list()` and `activity: false` are as they were. A sidecar passes `optional: ["authorizeActivityAccess"]` to `createHttpHooks` and serves the hook.
- Nothing else in this release breaks a 0.2 host; see "Idempotency" for one behaviour change.

### `ctx.api` headers and the idempotency key

- **`ctx.api(method, path, { query, body, headers })`.** A tool can send its own headers. `Authorization`, `Proxy-Authorization`, `Cookie`, `Host`, `Content-Length`, `Transfer-Encoding` and `Connection` stay under the connector's control: a tool that sets one (any letter case) gets an error and nothing is sent. A malformed header name or value is refused before the request, so it never reads as "the change MAY have been made".
- **Behaviour change — automatic `Idempotency-Key` on creates.** Every call of a write tool that is not already idempotent (`CREATE`: `readOnlyHint: false` without `idempotentHint: true`) now gets a key, exposed as `ctx.idempotencyKey` and sent by `ctx.api` as an `Idempotency-Key` header on every write (any method but `GET`/`HEAD`). The key is derived from the user, the tool name and the validated arguments (key order ignored, `reason` not included), so a retried call sends the same key. A second write inside one call gets a second, equally stable key. A header the tool sets itself wins. `UPDATE` tools get no key unless they ask (`defineTool({ idempotency: true })`): a content-derived key on an idempotent update would make a backend that honours keys ignore "set it back to A" after A, B, A. `idempotency: false` turns it off for one tool. **If your backend already reads an `Idempotency-Key` header, your create tools now send one**: two identical creates by the same user are then one create, as they already were for tools using `idempotencyKey()`. Set `idempotency: { header: false }` to keep 0.2 behaviour.
- **`createConnector({ idempotency: { header, prefix, separator } })`.** `header` renames the header or, with `false`, sends none (the key stays in `ctx.idempotencyKey`). Key format: `<prefix><separator><48 lowercase hex>`; defaults `mcp` and `-`, so `mcp-` plus 48 hex, 52 characters, all in `A-Z a-z 0-9 - _`. `prefix` is 1 to 32 of those characters, `separator` one of `-` `_` `.` `:`; the longest possible key is 81 characters. Bad values throw at startup.
- **`idempotencyKey(prefix, userId, parts)` is unchanged**: it returns the exact keys 0.2 returned (`mcp:<48 hex>`), pinned by a test, so keys a host has stored keep matching. It takes a fourth argument `{ separator }` for a backend that rejects `:`.

### Activity log redaction

- **`activity: { redact }`**: an array of field names or dotted paths, or `{ fields, custom }`. A bare name (`"password"`) matches that key at any depth; a path (`"card.number"`, `"payments.*.iban"`) matches from the root, `*` being any one key. Matching ignores letter case and sees through arrays. A matched value becomes `"[REDACTED]"`; the key stays.
- Applied before the row is stored, and before the size cap, to the arguments, to a write tool's stored result (the same rules, on the value the handler returned) and to the error text. Every removed value of 4 or more characters is also scrubbed from free text: a text result, the error message and the model's `reason`.
- Per tool: `defineTool({ redact: [...] })` adds rules; `redact: { fields, replaceGlobal: true }` uses only the tool's own. Global rules also cover rows that have no tool: `invalid` and `unknown_tool`.
- `custom(row)` runs last on `{ tool, outcome, isWrite, arguments, reason, result, error }` and returns any of the last four changed. It must be synchronous. If it throws or returns the wrong shape the row is stored with whole-field markers: never the raw values, never no row.
- Without any rule a row is byte-for-byte what 0.2 wrote.

### Revoking a user, and re-checking the host on refresh

- **`connector.revokeUser(userId, { deleteSessions = true })`** ends every connector grant of one user: unused codes are burnt, every refresh token is revoked, and the sessions behind them (the access tokens) are deleted through `deleteSession`. Browser sessions are not touched. Rows go first, so a rotation in flight loses its claim. A database or hook failure throws; calling again finishes the job (the sessions of every row revoked in the last hour are ended again). Returns `{ refreshTokens, codes, sessionIds, sessionsDeleted }`. **Call it on password change, user deactivation and "log out everywhere".**
- **`connector.internalRouter({ secret })`** serves the same for a host that is not this process: `POST <mount>/revokeUser` with `X-MCP-Hook-Secret` and `{ "userId": "5", "deleteSessions": true }` answers `200 { "result": ... }`, `403` for a wrong secret (before the body is read), `400` for a bad body, `503` with `Retry-After` when the database or a hook failed. It refuses to be built without a secret of 32+ characters. Mount it on a path the proxy does not route.
- **Optional hook `tokensValidAfter(userId)`** returns `null`, a `Date`, epoch **seconds**, or an ISO 8601 time **with a zone**. It is asked on every refresh (after `isUserActive`) and every code exchange; a grant issued at or before that time is refused with `invalid_grant` and its session ended. A hook that throws, or an answer that cannot be read (milliseconds, `0`, a time with no zone), is `500 server_error` with the token kept: it never reads as "no cut-off".
- **`createHttpHooks({ optional: [...] })`** adds optional hooks to the HTTP hooks. None by default, so a host that does not serve them is not called. `McpHooks.php` allows `tokensValidAfter` and `authorizeActivityAccess`.
- `validateHooks` still requires exactly the six hooks; an optional hook that is present must be a function. New exports: `OPTIONAL_HOOKS`, `createInternalRouter`.

### Activity log access

- **Hook `authorizeActivityAccess(req)`** (optional for the connector, required for the router). With it, `connector.activityRouter` authorizes every request itself: `{ scope: "all" }` (or `true`) sees every row, `{ scope: "own", userId }` sees only that user's rows whatever `user_id` the query asks for, anything else is `403`, and a hook that throws is `503` with nothing read. Behind a sidecar it is `POST <base>/authorizeActivityAccess` with `{ token, ip, userAgent }`, `token` being the caller's Bearer token.
- `connector.activity.router({ authorize })` builds the same router by hand.
- Responses carry `Cache-Control: no-store`.

### For a host upgrading from 0.2

- **Required only if you mount `activityRouter`: add `authorizeActivityAccess`** (above). To use the rest: call `revokeUser` from your password-change, deactivation and logout-everywhere code; list sensitive fields in `activity.redact`; check that your create routes honour `Idempotency-Key` (or turn the header off).
- Sidecar: mount `connector.internalRouter({ secret })`, block `/internal/*` at the proxy, and pass `optional: [...]` to `createHttpHooks` for each optional hook the host serves. `examples/sidecar/server.js` shows it; `examples/sidecar/package.json` pins `#v1.0.0`.
- `test/helpers/stack.js` now holds the database test helpers; `test/revoke.dbtest.js` and `test/activity.dbtest.js` are new.

No new SQL. No new dependencies. The six hook signatures and all tables are unchanged. `idempotencyKey()` keeps its `:` default in this major too: changing it would stop stored keys matching.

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
