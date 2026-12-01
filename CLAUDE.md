# CLAUDE.md

`mcp-connector-kit` is the shared MCP connector (OAuth 2.1 server + stateless
Streamable HTTP MCP endpoint) that Nidal's Express projects install from this
repo. README.md (Arabic) is the full guide: design, the six hooks, tools,
activity log, security rules, known limits. Read it before changing anything.

## Rules

- **Generic only.** Nothing project-specific lands here: no app names, no
  Daftra, no Atad, no table other than the `oauth_*` and `mcp_activity_log`
  tables in `sql/`. Project behaviour enters through the hooks, the tool list,
  `server.instructions`, `loginPage` and `api.messages`.
- **A tool calls a route through `ctx.api`, never a service or the database.**
  Keep `makeApi` refusing any path that leaves the loopback origin.
- **No new runtime dependencies.** Peer deps are express and zod 4 only. The
  device VM where projects are often built cannot reach the npm registry.
- **Changing a hook's signature, a table, or `createConnector` options is a
  major version.** Every project pins a tag and updates on its own schedule.
- CommonJS, Node 20+, `"use strict"`, 2-space indent, double quotes.

## Commands

```bash
npm test                                                           # unit tests, no DB
MCP_KIT_TEST_DB_URL='mysql://user:pass@127.0.0.1:3306/?allowPublicKeyRetrieval=true' npm run test:db  # full flow on a throwaway DB
```

MySQL 8.4+ authenticates with `caching_sha2_password`, which mysql2 refuses
over plain TCP without `allowPublicKeyRetrieval=true` (fine on loopback). Keep
the quotes: zsh treats an unquoted `?` as a glob. The user needs `CREATE DATABASE`.

A new test file must match `test/*.test.js` (no DB) or `test/*.dbtest.js`
(needs `MCP_KIT_TEST_DB_URL`; skipped without it). Any change to OAuth, the
store or the routers must keep the three `test/*.dbtest.js` files passing:
they are the only tests of single-use codes, refresh rotation, deactivated
users, revocation (`revokeUser` included) and what the activity log stores
and shows. They share `test/helpers/stack.js`.

## Releasing

Bump `version`, add a `CHANGELOG.md` entry (call out any new SQL file), get
it merged to `main`, then ask Nidal to create the `vX.Y.Z` tag on the GitHub
releases page: cloud Claude sessions cannot push tags (the git proxy drops
them and the refs API is read-only). Projects move by changing the tag (or a
commit sha until the tag exists) in their `package.json`.
