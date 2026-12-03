# Upload links: getting a user's image into the host

Status: approved by Nidal on 2026-12-03. Target version: 1.1.0.

## Intent

A user talking to Claude (or ChatGPT) has a picture, for example a receipt or
a product photo, and the host project needs the picture itself stored, not
only what is written on it.

A model can see an attached image but cannot hand its bytes to a remote MCP
tool: tool arguments are text the model writes. Claude has no documented way
to pass an attachment to a custom connector. So the bytes need another road
into the host. The kit builds that road once, so each project does not
rebuild the page, the link signing and the checks.

## Goals

- A tool can ask for a short-lived **upload link** bound to one user and one
  host route. The user opens it, picks an image, and the image reaches that
  host route as that user.
- The same link accepts a direct upload (raw bytes over HTTP), so a model
  whose sandbox can read the attachment and reach the host can upload it
  itself without the user picking the file again.
- Every route guard of the host stays in force: the upload reaches the host
  as a loopback call with the user's own token, exactly like `ctx.api`.
- No new table, no new runtime dependency, nothing project-specific.
- A host that does not turn the feature on sees no change at all.

## Non-goals

- Returning images from a tool to the model (image content in tool results).
- ChatGPT's `openai/fileParams` (a tool field that receives a download URL).
  It is a separate task on top of this one.
- Non-image files (PDF and others). The type table is one map, so adding a
  type later is small, but 1.1.0 ships images only.
- Storing the file. The kit never writes a file to disk or a database; the
  host route does.
- Telling the model the host's answer to the upload (see "Known limits").

## Anti-goals

- A link that works as a general API credential. A leaked link must allow
  one thing: sending one file to one route, for a few minutes.
- The user's session token readable by anyone who holds the link, or stored
  in the activity log, a proxy access log or browser history in usable form.
- An upload path that skips the host's own permission checks.

## Constraints

- CommonJS, Node 20+, peer deps express and zod 4 only. Node 20 has global
  `fetch`, `FormData`, `Blob` and `crypto`; no multipart parser is available,
  so the kit never *parses* multipart.
- Tables: only `oauth_*` and `mcp_activity_log`. The link is therefore
  stateless.
- Must work when the kit runs as a sidecar next to a non-Node host: the
  upload is forwarded to `api.base`, wherever that is.
- Versioning (my call, Nidal to correct): 1.1.0. CLAUDE.md says changing
  `createConnector` options is a major version; README "إصدار نسخة" says a
  feature is minor. I read the CLAUDE.md rule as "changing what an existing
  option means". A new *optional* option, a new `ctx` member and a new
  activity `event` value break no existing host. No SQL file. A host UI that
  lists activity rows will start seeing `upload` rows only after the host
  turns `uploads` on.

## Approaches considered

1. **Kit-served upload link (chosen).** Described below. One extra step for
   the user, but it works on every client, keeps route guards, and is built
   once.
2. **Each host builds its own upload flow.** Zero kit code and possible
   today (a host route returns its own upload URL through `ctx.api`). Every
   project would rebuild the page, the signing and the checks, which is what
   the kit exists to prevent.
3. **Base64 image inside tool arguments.** Rejected: the MCP endpoint caps
   a request at 1 MB, arguments are stored in the activity log, arguments are
   hashed into the idempotency key, and a model cannot reproduce an image's
   bytes as text.

Nidal picked approach 1 on 2026-12-03.

## Design

### What a tool author writes

```js
defineTool({
  name: "attach_expense_receipt",
  description: "Gives the user a link to upload the receipt photo of an expense.",
  schema: { expense_id: z.number().int() },
  annotations: UPDATE,
  handler: async ({ expense_id }, ctx) => {
    const link = ctx.uploadLink({
      path: `/api/expenses/${expense_id}/receipt`, // host route, multipart
      label: `Receipt for expense ${expense_id}`,  // shown on the page
    });
    return { upload_page: link.url, expires_at: link.expiresAt, direct_upload: link.direct,
             next: "Ask the user to open upload_page and pick the photo, then confirm with get_expense." };
  },
});
```

`ctx.uploadLink(opts)` is synchronous and makes no network call.

| Option | Default | Meaning |
|---|---|---|
| `path` | required | Host route, same rule as `ctx.api`: must stay on the API origin. |
| `method` | `"POST"` | `"POST"` or `"PUT"` only. |
| `query` | none | Query for the host route. |
| `field` | `"file"` | Multipart field name the host route reads. |
| `fields` | none | Extra multipart text fields (string values). |
| `label` | none | Short text shown on the page so the user knows what they upload for. Max 200 chars. |
| `accept` | jpeg, png, webp | Subset of the kit's known image types. |
| `maxBytes` | connector's `uploads.maxBytes` | May only lower the connector limit. |
| `ttlSeconds` | connector's `uploads.ttlSeconds` | May only lower it. |

Returns `{ id, url, expiresAt, direct: { url, method: "POST", ticketHeader, ticket } }`.
`id` is a short non-secret link id (hex of the ticket's `jti`); a tool that
puts it in its result makes the later `upload` activity row traceable to
this call.
`url` is the page link for the user. `direct` is for a model that can upload
the bytes itself. A bad option is the tool author's mistake and throws a
plain `Error` (as `ctx.api` headers do). When `uploads` is not configured,
`ctx.uploadLink` throws an Error saying so.

### Connector option

```js
createConnector({
  // ...
  uploads: {
    secret: process.env.MCP_UPLOAD_SECRET, // required, 32+ chars; refused at startup otherwise
    path: "/mcp-upload",                   // where the host mounts connector.uploadRouter
    maxBytes: 10 * 1024 * 1024,            // default 10 MB
    ttlSeconds: 600,                       // default 10 minutes, max 3600
    texts: {},                             // page text overrides
  },
});
app.use("/mcp-upload", connector.uploadRouter);
```

`connector.uploadRouter` is `null` when `uploads` is absent. `publicOrigin`
is used to build the links, the same way the OAuth metadata uses it.

### The ticket

A ticket is the whole state of a link: an AES-256-GCM encrypted, base64url
JSON payload. The key is derived from `uploads.secret` (HKDF-SHA256 with a
fixed info string, so the secret is never used raw). Payload:

`{ v: 1, tok, uid, method, path (with query), field, fields, label, accept, max, exp, jti }`

On the wire a ticket is `mcpu1.<base64url>`: a fixed prefix followed by one
unbroken base64url run. The prefix is what lets the activity log recognise
and remove any ticket by its shape (below).

- `tok` is the user's access token, the one `ctx.api` already carries. It is
  what lets the upload reach the host as the user with no table. It is
  encrypted, so holding a ticket does not reveal it.
- `exp` is epoch seconds. `jti` is 16 random bytes, used for the idempotency
  key and the activity log.
- A ticket that fails to decrypt, has an unknown `v`, or is expired is
  refused with the same generic answer.
- Rotating `uploads.secret` kills outstanding links. That is acceptable
  (they live minutes).

The page link carries the ticket in the URL **fragment**:
`<publicOrigin><uploads.path>/#<ticket>`. A fragment is not sent to the
server, so it stays out of proxy access logs and `Referer`. The page's
script reads it and sends it in the `X-MCP-Upload-Ticket` request header.

### The router (`lib/uploadRouter.js`, pure helpers in `lib/uploadCore.js`)

`GET <path>/` serves one static page: no ticket data in the HTML, so it is
the same for everyone. Headers: `Cache-Control: no-store`,
`Referrer-Policy: no-referrer`, a strict CSP with a script nonce, no external
assets, `X-Frame-Options: DENY`. Page text uses `loginPage.locale` (the same
option the login page reads; its default is English) with the kit's own
upload texts in `ar` and `en`, and `uploads.texts` overrides them. The script:

1. reads the ticket from the fragment; with none, shows "link is not valid";
2. asks `POST <path>/info` (ticket in the header) for `{ label, accept, maxBytes, expiresAt }` and shows the label and limits;
3. offers a file input (`accept` set from the ticket) and a preview;
4. on submit, `POST <path>/file` with the raw file as the body, the ticket
   header and `X-MCP-Upload-Filename` (percent-encoded);
5. shows success ("uploaded, go back to the conversation") or the error.
   After a success the user may still pick another photo and send again
   until the link expires (the wrong-photo case).

`POST <path>/file` is also the direct-upload endpoint. Steps, in order:

1. Rate limit (the connector's `rateLimit`, keyed by IP).
2. Decrypt and validate the ticket. Failure: `401 { error: "invalid_or_expired_link" }`.
3. Read the raw body with `express.raw({ type: () => true, limit: ticket.max })`.
   Over the limit: `413`. Empty: `400`.
4. Detect the type from **magic bytes**, never from `Content-Type` or the
   file name. Not in the ticket's `accept`: `415`. Known types: JPEG, PNG,
   WebP, GIF (GIF only when a link asks for it).
5. Build the file name: the sent name reduced to a safe base name (letters,
   digits, `-`, `_`, `.`, max 100 chars), with its extension replaced by the
   detected type's. No name sent: `upload.<ext>`.
6. Forward to the host: `fetch(new URL(path, api.base))` with `ticket.method`,
   `Authorization: Bearer <tok>`, `Accept: application/json`, a `FormData`
   body holding `fields` and the file as a `Blob` of the detected type under
   `field`, the connector's timeout, and the idempotency header (below).
   The origin check of `makeApi` is repeated here.
7. Answer the browser: `200 { ok: true }` on a 2xx. On failure, a status
   and a machine code only (`link_expired` for a host 401, `forbidden`,
   `not_found`, `conflict`, `host_error`, `no_answer`); the page maps the
   code to the kit's own localized upload text. `api.messages` is not used
   here: it is written for the model and embeds the host's error detail.
   **Nothing from the host's body, success or failure, reaches the
   browser.** The host's error detail goes only to the activity row.
8. Record one activity row (below). A failing recorder never changes the
   answer.

`POST <path>/info` does steps 1 and 2 and returns only label, accept,
maxBytes and expiresAt.

### Single use and retries

A stateless ticket cannot be made single-use by the kit. Instead every
forward carries an idempotency key derived from the link **and the file**:
`<prefix><separator><48 hex of sha256("upload" + jti + sha256(bytes))>`, in
the connector's configured idempotency header (skipped when
`idempotency.header` is `false`). The same photo sent twice (a double click,
a network retry) is one key, so a host that honours the header stores it
once. A different photo on the same link is a different key, so the user can
correct a wrong pick. The README says plainly: within the TTL a link can
deliver more than one file, so the host route must replace rather than
append, or honour the key.

### Activity log

- **A ticket must never be stored, in any row.** The activity entry builder
  removes every ticket-shaped string (`mcpu1.` followed by base64url) from
  the arguments, result, error and reason of every row before it is stored,
  replacing it with `[REDACTED]`. This is by shape, not by a per-call list,
  so it also covers a later call that repeats the link in `reason` or in an
  argument. It runs whether or not the host configured `activity.redact`
  (today `redactCall` returns the row untouched when there are no rules, so
  this is a new step, not the existing one) and before the size cap, so a
  ticket cut in half by truncation cannot survive. Not configurable. It
  runs only when `uploads` is on, so a host without the feature keeps
  byte-for-byte rows.
- **Each upload attempt that passes ticket validation is one row**: event
  `upload`, the user id from the ticket, tool column empty, outcome `ok` or
  `error`, arguments `{ link_id, method, path, mime, bytes, label }`, on failure the
  host's status and its `error` string when it sent one (ticket-scrubbed and
  cut to the existing error cap; field redaction rules do not apply to free
  text), and the uploader's ip. The table has no user-agent
  column and this design adds none; `client_name` stays empty. No file content, no
  file name from the client. A refused ticket writes no row (there is no
  trusted user to attach it to).
- `event` is `varchar(32)` with no ENUM, so `upload` needs no SQL. Add it to
  `EVENTS` in `lib/activity.js`: the list filter drops any event value not
  in that list, so without it `?event=upload` would silently return
  everything.

### Known limits (go into the README, Arabic)

- Anyone holding a link within its TTL can upload one image to that one
  route as that user. They cannot read anything or reach another route.
  Keep the TTL short.
- The ticket contains the user's session token, encrypted. Its safety is
  the safety of `uploads.secret`: a leaked secret plus a captured link gives
  the session. Treat it like the sidecar hook secret.
- The model is not told what the host answered. Design the flow so the
  target exists first (create the expense, then attach to it) and confirm
  with a read tool. "Upload first, then create a record from the returned
  id" needs the host to expose its own "recent uploads" read route.
- The file is buffered in memory once (up to `maxBytes`) in the kit process.
- iPhone photos are HEIC; Safari converts to JPEG when the file input does
  not accept HEIC, which is the case here. A HEIC sent by direct upload is
  refused with `415`.
- Whether Claude's sandbox can reach a host and upload by itself is not
  established. It must be probed against a real deployment; nothing in this
  design depends on it.

## Tests

- `test/uploadCore.test.js` (no DB): ticket round trip; tampered, expired,
  wrong-secret and wrong-version tickets refused; option validation
  (`maxBytes`/`ttlSeconds` can only go down, method, accept, path leaving the
  origin); magic-byte detection per type and for look-alikes (a text file
  named `.png`, a PNG sent as `image/jpeg`); file-name sanitising;
  idempotency key stable per ticket and different across tickets.
- `test/uploadRouter.test.js` (no DB, injected `fetch`, a real Express app):
  page headers; info; a good upload forwards the right method, URL, bearer,
  multipart field, type and idempotency header; `413`, `415`, `401`, host
  401/403/5xx mapped; the host's body never reaches the browser; the token
  never appears in any response.
- Activity: a tool result holding a link is stored with the ticket
  redacted; an upload writes an `upload` row with the listed fields. Extend
  `test/activity.dbtest.js` for what is stored and shown, since it is the
  only test of the real table.
- TDD per the project rules: each guard proven by breaking it once.
- The three existing `test/*.dbtest.js` files keep passing.

## Docs and release

README (Arabic): a new "رفع الصور" section under the tools section with the
example above, the option table, the host route contract (multipart, field
name, idempotency header), and the known limits. CHANGELOG 1.1.0: additive,
no SQL file. `package.json` version bump. CLAUDE.md needs no change.

## Left to the builder

- Exact page markup and wording, reusing `loginPage.js` layout helpers where
  they fit.
- Internal module split and helper names.
- Where `ctx.uploadLink` is attached. Note `toolContext` returns the shared
  batch ctx for tools without an idempotency key, so it must be present on
  both the shared ctx and the per-call one.
- Exact safe-message wording for upload failures.
