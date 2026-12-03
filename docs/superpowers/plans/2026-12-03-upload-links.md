# Upload Links Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A tool can mint a short-lived upload link; the user (or the model) sends one image to it and the kit forwards it to one host route as that user.

**Architecture:** A stateless AES-256-GCM ticket carries the user's token and the target route. A new Express router serves a static page and a raw-body receiver that checks the ticket and the image's magic bytes, then forwards multipart to the host over loopback. The activity log strips tickets by shape and records each upload.

**Tech Stack:** Node 20+ CommonJS, express (peer), zod 4 (peer), `node:crypto`, global `fetch`/`FormData`/`Blob`, `node:test`.

**Spec:** `docs/superpowers/specs/2026-12-02-upload-links-design.md`

## Global Constraints

- No new runtime dependency. No new table, no SQL file.
- `"use strict"`, 2-space indent, double quotes, CommonJS.
- Nothing project-specific (no app names) in `lib/`, tests or docs examples beyond generic "expense".
- A host without `uploads` gets byte-for-byte the rows and behaviour of 1.0.0.
- Nothing from the host's response body reaches the browser. The token never appears in any response or log line.
- TDD: failing test first; for each guard, break it once, quote the failure, revert.
- While working run only the task's test file. Full suite once, in Task 5.
- Commit with explicitly staged paths. Never `git add -A`. Never push.
- Version 1.1.0.

## Review Focus

1. Ticket header that is garbage, empty, 8 KB long or has a valid prefix and random tail → `401 invalid_or_expired_link`, never a 500. (Task 3)
2. Body over the ticket's `max`, with and without `Content-Length` → `413 too_large`, and an `upload` error row. (Task 3)
3. Host answers HTML, an empty body or non-JSON on failure → `502 host_error`, row recorded, no crash, nothing of the body in the response. (Task 3)
4. File name that is Arabic, has path separators, or is malformed percent-encoding (`%E0%A4%A`) → a safe fallback name, never a 500. (Tasks 1 and 3)
5. Token expired between minting and upload (host 401) → `401 link_expired`, and the page tells the user to ask for a new link. (Task 3)

---

### Task 1: `lib/uploadCore.js` (pure)

**Files:**
- Create: `lib/uploadCore.js`
- Test: `test/uploadCore.test.js`

**Interfaces — Produces:**

```js
TICKET_PREFIX = "mcpu1."
TICKET_RE = /mcpu1\.[A-Za-z0-9_-]{20,}/g
TICKET_HEADER = "X-MCP-Upload-Ticket"
FILENAME_HEADER = "X-MCP-Upload-Filename"
IMAGE_TYPES = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif" }
DEFAULT_ACCEPT = ["image/jpeg", "image/png", "image/webp"]
DEFAULT_MAX_BYTES = 10 * 1024 * 1024;  HARD_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_TTL_SECONDS = 600;  MAX_TTL_SECONDS = 3600;  MIN_TTL_SECONDS = 30

uploadsConfig(input) -> null | { key: Buffer(32), path, maxBytes, ttlSeconds, texts }
sealTicket(key, payload) -> "mcpu1.<base64url(iv12 | ciphertext | tag16)>"
openTicket(key, ticket, nowSeconds) -> payload | null      // never throws
makeUploadLink({ config, origin, apiBase, token, userId, now = Date.now }) -> uploadLink(opts)
detectImage(buffer) -> mime | null
safeFileName(rawHeaderValue, mime) -> string
uploadIdempotencyKey({ prefix, separator }, jti, bytes) -> string
```

- `uploadsConfig(undefined)` is `null`. Otherwise: `secret` a string of 32+ chars; `path` default `"/mcp-upload"`, must start with `/` and not end with `/`; `maxBytes` integer 1..HARD_MAX_BYTES; `ttlSeconds` integer MIN..MAX. Any violation throws `Error("mcp-connector-kit: uploads.<field> ...")`. Key: `crypto.hkdfSync("sha256", secret, "", "mcp-connector-kit/upload-ticket/v1", 32)`.
- Ticket payload: `{ v: 1, tok, uid, method, path, field, fields, label, accept, max, exp, jti }`. `openTicket` returns `null` for: wrong prefix, bad base64url, auth failure, non-object JSON, `v !== 1`, `exp <= nowSeconds`.
- `uploadLink(opts)` options and limits exactly as the spec table. Additional pins: `fields` at most 10 keys, string values of at most 500 chars; `label` at most 200 chars; `accept` non-empty subset of `IMAGE_TYPES` keys; `maxBytes`/`ttlSeconds` above the connector's throw (they may only lower it). `path` is resolved with `new URL(path, apiBase)`, the origin must equal `new URL(apiBase).origin`, `query` is applied like `makeApi` does, and the ticket stores `pathname + search`. Every violation throws a plain `Error` starting `ctx.uploadLink:`. `jti` is `crypto.randomBytes(16).toString("hex")`. Returns `{ id: jti, url: origin + config.path + "/#" + ticket, expiresAt: ISO string, direct: { url: origin + config.path + "/file", method: "POST", ticketHeader: TICKET_HEADER, ticket } }`.
- `detectImage`: JPEG `FF D8 FF`; PNG the 8-byte signature; GIF `GIF87a`/`GIF89a`; WebP `RIFF` at 0 and `WEBP` at 8 (needs 12 bytes).
- `safeFileName`: `decodeURIComponent` in a try (failure → no name); take the part after the last `/` or `\`; drop the extension; keep `[A-Za-z0-9_-]`, others dropped; cut to 80; empty → `upload`; append `.` + the detected type's extension.
- `uploadIdempotencyKey`: `prefix + separator + sha256("upload\n" + jti + "\n" + sha256hex(bytes)).hex.slice(0, 48)`.

- [ ] **Step 1: Write failing tests** in `test/uploadCore.test.js`:
  - config: `undefined → null`; 31-char secret, `path: "x"`, `maxBytes: 0`, `maxBytes: HARD_MAX_BYTES + 1`, `ttlSeconds: 3601` each throw; defaults are `/mcp-upload`, 10 MB, 600.
  - ticket: round trip returns the payload; starts with `mcpu1.` and matches `TICKET_RE` whole; one flipped character → `null`; other key → `null`; `exp` equal to now → `null`; `v: 2` → `null`; `""`, `"mcpu1."`, `"mcpu1." + "A".repeat(8000)`, `"mcpu1.!!!"` → `null` without throwing; the ticket string does not contain the token.
  - link: defaults (`POST`, `file`, DEFAULT_ACCEPT, connector max and ttl); `url` is `https://h.example/mcp-upload/#<ticket>`; `direct.url` ends `/mcp-upload/file`; opening `direct.ticket` yields `tok`, `uid`, `path: "/api/x/5/receipt?kind=a"` for `query: { kind: "a" }`; `id` is 32 hex and equals the payload's `jti`; throws for `method: "DELETE"`, `path: "http://evil.example/x"`, `path: "//evil.example/x"`, `maxBytes` above config, `ttlSeconds` above config, `accept: []`, `accept: ["application/pdf"]`, 11 fields, a non-string field value, a 201-char label.
  - detect: one minimal buffer per type → its mime; `Buffer.from("hello.png")`, an empty buffer, 3 bytes `FF D8 FF` → jpeg, 2 bytes `FF D8` → `null`, `RIFF....WAVE` → `null`.
  - file name: `"photo.HEIC"` + jpeg → `photo.jpg`; `encodeURIComponent("فاتورة.png")` + png → `upload.png`; `"..%2F..%2Fetc%2Fpasswd"` → `passwd.jpg`; `"%E0%A4%A"` → `upload.jpg`; `undefined` → `upload.jpg`; a 300-char name → base of 80.
  - idempotency: same jti and bytes → equal; other bytes → differs; other jti → differs; shape `mcp-` + 48 hex with `{ prefix: "mcp", separator: "-" }`.
- [ ] **Step 2:** `node --test test/uploadCore.test.js` → FAIL (module not found).
- [ ] **Step 3:** Implement `lib/uploadCore.js`.
- [ ] **Step 4:** Same command → PASS. Prove two guards bite: remove the origin check, then the `exp` check; quote each failure; revert.
- [ ] **Step 5:** `git add lib/uploadCore.js test/uploadCore.test.js && git commit -m "feat(uploads): tickets, link options and image sniffing"`

### Task 2: activity log — ticket scrub and upload rows

**Files:**
- Modify: `lib/activity.js` (`EVENTS`, `buildToolCallEntry`, exports)
- Test: `test/activity.test.js`

**Interfaces:**
- Consumes: `TICKET_RE` from Task 1.
- Produces:
  - `EVENTS.UPLOAD = "upload"`.
  - `scrubTickets(value)`: a string with every `TICKET_RE` match replaced by `REDACTED`; arrays and plain objects walked (values only, depth cap `MAX_REDACT_DEPTH`); anything else returned as is.
  - `buildToolCallEntry(call, who, redaction)`: when `redaction && redaction.scrubTickets === true`, `scrubTickets` is applied to the redacted `arguments`, `reason`, `result` and `error` **before** `serializeArgs`/`cut`. Without the flag the output is unchanged.
  - `buildUploadEntry({ userId, linkId, method, path, mime, bytes, label, outcome, code, status, detail, ip, durationMs })` → row with `event: "upload"`, `user_id`, `session_id: null`, `client_id: null`, `client_name: null`, `tool: null`, `is_write: 1`, `outcome` (`"ok"` | `"error"`), `arguments: serializeArgs({ link_id, method, path, mime, bytes, label })` (undefined members omitted), `reason: null`, `result_excerpt: null`, `error_message`: `null` on ok, else `cut(scrubTickets([code, status, detail].filter(Boolean).join(": ")), MAX_ERROR_CHARS)`, `duration_ms`, `ip: cut(ip, 64)`.

- [ ] **Step 1: Write failing tests:**
  - a write call whose text result holds `https://h/mcp-upload/#<ticket>` and whose `reason` and an argument repeat the ticket: with `{ scrubTickets: true }` the entry's `result_excerpt`, `reason` and `arguments` contain `[REDACTED]` and no `mcpu1.`; with `{}` or `null` redaction the entry equals what the current code returns (deep-equal against the same call built before the flag existed — assert the ticket is still present).
  - a result longer than `MAX_RESULT_CHARS` with the ticket straddling the cap → no `mcpu1.` fragment survives.
  - `parseListFilters({ event: "upload" }).event === "upload"`.
  - `buildUploadEntry` ok and error shapes as above; `detail` holding a ticket is scrubbed.
- [ ] **Step 2:** `node --test test/activity.test.js` → the new tests FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS. Prove the scrub bites: skip it for `reason`; quote the failure; revert.
- [ ] **Step 5:** `git add lib/activity.js test/activity.test.js && git commit -m "feat(activity): never store an upload ticket; upload rows"`

### Task 3: the page and the router

**Files:**
- Create: `lib/uploadPage.js`, `lib/uploadRouter.js`
- Test: `test/uploadRouter.test.js`

**Interfaces:**
- Consumes: everything Task 1 produces; `buildUploadEntry` from Task 2; `layout`, `esc` from `lib/loginPage.js`.
- Produces:
  - `uploadPage.TEXTS = { ar, en }` with keys `dir, title(app), heading, pick, send, sending, done, again, limits(maxMb), errors: { invalid_or_expired_link, link_expired, too_large, empty, unsupported_type, forbidden, not_found, conflict, host_error, no_answer, rate_limited }`; `renderUploadPage({ appName, locale, texts, nonce })` → HTML string. The texts object is embedded as JSON for the script; the page holds no ticket data.
  - `createUploadRouter({ config, apiBase, timeoutMs = 130_000, idempotency, page = {}, rateLimit, fetchImpl = fetch, onUpload, logger = console, now = Date.now })` → express Router. `idempotency` is the result of `tools.idempotencyConfig`. `onUpload(entryInput)` receives the argument of `buildUploadEntry`; a throwing `onUpload` never changes the response.

Routes and answers (all JSON except the page):

| Route | Result |
|---|---|
| `GET /` | 200 HTML; headers `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; script-src 'nonce-<n>'; style-src 'unsafe-inline'; img-src blob:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'` |
| `POST /info` | 200 `{ label, accept, maxBytes, expiresAt }` or 401 |
| `POST /file` | see below |

`POST /file` order: rate limit (`rateLimit({ windowMs: 60_000, max: 30 })`, also on `/info`) → `openTicket` from the `X-MCP-Upload-Ticket` header (`401 { error: "invalid_or_expired_link" }`) → `express.raw({ type: () => true, limit: ticket.max })` built per request (`413 too_large` via the body-parser error, mapped in the router's own error handler) → empty or non-Buffer body `400 empty` → `detectImage` not in `ticket.accept` → `415 unsupported_type` → origin re-check of `new URL(ticket.path, apiBase)` → forward → answer.

Forward: `fetchImpl(url, { method: ticket.method, headers, body: FormData, signal: AbortSignal.timeout(timeoutMs) })`. Headers: `Authorization: Bearer <tok>`, `Accept: application/json`, and `[idempotency.header]: uploadIdempotencyKey(idempotency, jti, bytes)` unless `idempotency.header === false`. Do not set `Content-Type` (fetch sets the multipart boundary). FormData: each `fields` entry, then `field` → `new Blob([bytes], { type: mime })` with `safeFileName(req.get(FILENAME_HEADER), mime)`.

Host status → response: 2xx → `200 { ok: true }`; 401 → `401 link_expired`; 403 → `403 forbidden`; 404 → `404 not_found`; 409 → `409 conflict`; anything else → `502 host_error`; fetch throws → `504 no_answer`. Body is always exactly `{ ok: true }` or `{ error: <code> }`.

Activity: every request that passed ticket validation calls `onUpload` once with `{ userId: uid, linkId: jti, method, path, mime, bytes: length, label, outcome, code, status, detail, ip: req.ip, durationMs }`; `detail` is the host body's `error` when it is a string (read with `res.text()` then a guarded `JSON.parse`), otherwise undefined. `/info` and refused tickets record nothing.

Page script: read `location.hash.slice(1)`; no ticket → show `errors.invalid_or_expired_link`; `POST info`; file input with `accept` from info; `URL.createObjectURL` preview; client-side size check against `maxBytes`; `fetch("file", { method: "POST", body: file, headers: { [TICKET_HEADER]: ticket, [FILENAME_HEADER]: encodeURIComponent(file.name) } })`; show `done` or `errors[code]` (unknown code → `host_error`); after success the user may pick again. Label rendered with `textContent`, never `innerHTML`.

- [ ] **Step 1: Write failing tests** in `test/uploadRouter.test.js` (real express app on an ephemeral port, injected `fetchImpl` that records `{ url, init }` and returns a configurable status/body; `onUpload` collects calls):
  - page: status 200, each header above present, CSP nonce equals the script tag's nonce, HTML has no `mcpu1.`; `locale: "ar"` gives `dir="rtl"`.
  - info: valid ticket → the four fields; no header, garbage, 8 KB tail, expired → 401 `invalid_or_expired_link` (Review Focus 1).
  - good upload (a real minimal PNG, header name `receipt.png`): 200 `{ ok: true }`; the forwarded URL is `http://127.0.0.1:<x>/api/expenses/5/receipt`, method POST, `Authorization: Bearer tok-abc`, an `Idempotency-Key` of `mcp-` + 48 hex, `init.body instanceof FormData`, `body.get("file")` is a Blob of type `image/png`, name `receipt.png`, bytes equal; extra `fields` present; no `Content-Type` header set by the kit; one `onUpload` call with `outcome: "ok"`, `bytes`, `mime`, `linkId`.
  - same file twice → same key; different file on the same ticket → different key.
  - `idempotency.header: false` → no key header.
  - PNG bytes sent with `Content-Type: image/jpeg` and name `x.jpg` → forwarded as `image/png`, `x.png`.
  - text body named `a.png` → 415; `onUpload` `outcome: "error"`, `code: "unsupported_type"`; nothing forwarded.
  - GIF when the ticket accepts only the defaults → 415.
  - body of `max + 1` bytes → 413 `too_large` with one error row, both with `Content-Length` and with a chunked stream (Review Focus 2).
  - empty body → 400 `empty`.
  - host 401/403/404/409/500 → the mapped status and code; the host body `{ error: "SECRET-DETAIL" }` appears in `onUpload.detail` and **nowhere** in the response text; host answering `<html>boom</html>` with 500, and an empty 500 → 502 `host_error`, no throw (Review Focus 3, 5).
  - fetch rejects → 504 `no_answer`.
  - file-name header `%E0%A4%A` → 200, forwarded name `upload.png` (Review Focus 4).
  - no response body or header contains `tok-abc`.
  - `onUpload` throwing → the upload still answers 200.
  - a ticket whose `path` leaves the origin (sealed by hand in the test) → 401, nothing forwarded.
- [ ] **Step 2:** `node --test test/uploadRouter.test.js` → FAIL.
- [ ] **Step 3:** Implement `lib/uploadPage.js` then `lib/uploadRouter.js`.
- [ ] **Step 4:** PASS. Prove two guards bite: sniff from `Content-Type` instead of magic bytes; return the host body on failure. Quote each failure; revert.
- [ ] **Step 5:** `git add lib/uploadPage.js lib/uploadRouter.js test/uploadRouter.test.js && git commit -m "feat(uploads): upload page and receiver"`

### Task 4: wiring

**Files:**
- Modify: `lib/mcpRouter.js`, `index.js`
- Test: `test/connector.test.js`, `test/activity.dbtest.js`

**Interfaces:**
- Consumes: `uploadsConfig`, `makeUploadLink`, `createUploadRouter`, `buildUploadEntry`.
- Produces:
  - `createMcpRouter({ ..., uploads })` where `uploads` is the parsed config or `null`. `ctx.uploadLink` is always a function: with config it is `makeUploadLink({ config, origin: resolveOrigin({ envOrigin: publicOrigin, protocol: req.protocol, host: req.get("host") }), apiBase: api.base || defaultBase(), token, userId: session.user.id })`; without it throws `Error("ctx.uploadLink: uploads are not configured (createConnector({ uploads: { secret } }))")`. It is on the shared ctx, so the per-call `{ ...ctx }` carries it.
  - `createConnector({ uploads })`: parsed once at startup with `uploadsConfig` (bad values throw at startup). `connector.uploadRouter` is the router, or `null` without `uploads`. Its `page` is `{ appName, locale: loginPage.locale, texts: uploads.texts }`, its `rateLimit` the connector's, `onUpload` → `activityStore.recordSafe(buildUploadEntry(input))` when the log is on, plus one `logger.log("[mcp] user=<id> upload <outcome> <bytes>b")` line. `redaction` gets `scrubTickets: true` only when `uploads` is set.
  - New exports from `index.js`: `createUploadRouter`, `uploadCore`.

- [ ] **Step 1: Write failing tests** in `test/connector.test.js`: without `uploads`, `connector.uploadRouter === null` and a tool calling `ctx.uploadLink({ path: "/x" })` returns an `isError` result naming `uploads`; with a 31-char secret `createConnector` throws; with a good secret, a tool's `ctx.uploadLink` result `url` starts with `publicOrigin + "/mcp-upload/#mcpu1."` and the ticket opens to the caller's token and user id; a tool with `UPDATE` annotations (shared ctx) and one with `CREATE` (per-call ctx) both get it.
- [ ] **Step 2:** `node --test test/connector.test.js` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Extend `test/activity.dbtest.js` (via `test/helpers/stack.js`, enabling `uploads` in the stack): a write tool returning a link stores a row whose `result_excerpt` has `[REDACTED]` and no `mcpu1.`; one upload through `uploadRouter` stores an `upload` row with `link_id`, `mime`, `bytes`; `GET activity?event=upload` returns only it. Run with `MCP_KIT_TEST_DB_URL` if set; if it is not set, say so in the report rather than claiming it passed.
- [ ] **Step 6:** `git add lib/mcpRouter.js index.js test/connector.test.js test/activity.dbtest.js test/helpers/stack.js && git commit -m "feat(uploads): ctx.uploadLink and connector.uploadRouter"`

### Task 5: docs, version, full suite

**Files:**
- Modify: `README.md`, `CHANGELOG.md`, `package.json`, `package-lock.json` (version field only), `index.js` header comment

- [ ] **Step 1:** README (Arabic, the existing voice): new `### رفع الصور (upload links)` under `## الأدوات` with the tool example from the spec, the `uploads` option table, mounting `connector.uploadRouter`, the host route contract (multipart, `field`, `fields`, the idempotency header, "replace, do not append"), the flow order (create the record, then attach, then confirm with a read tool), and a sidecar note (the router must be on a publicly routed path, unlike the hooks path). Add every bullet of the spec's "Known limits" to `## حدود معروفة`. Add `uploads` to the config list in the `createConnector` JSDoc and `ctx.uploadLink` wherever `ctx.api` is documented.
- [ ] **Step 2:** CHANGELOG `## 1.1.0 — 2026-12-03`: additive, no SQL file; `uploads` option, `ctx.uploadLink`, `connector.uploadRouter`, the `upload` activity event, the ticket scrub; "a host that does not set `uploads` changes nothing".
- [ ] **Step 3:** `package.json` and lock `version` → `1.1.0`.
- [ ] **Step 4:** `npm test` → all pass; quote the counts. `npm run test:db` if `MCP_KIT_TEST_DB_URL` is available; otherwise report it as not run.
- [ ] **Step 5:** `git add README.md CHANGELOG.md package.json package-lock.json index.js && git commit -m "mcp-connector-kit 1.1.0: upload links"`
