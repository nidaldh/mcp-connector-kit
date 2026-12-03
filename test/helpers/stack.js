"use strict";

// Shared by the *.dbtest.js files: a throwaway MySQL database, a pretend host
// (users, server-side sessions, a bearer-guarded API) and the connector
// mounted on it. Moved here unchanged from flow.dbtest.js; startStack only
// gained its options.

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");
const { z } = require("zod");
const { createConnector, defineTool, CREATE, UPDATE } = require("../..");

const URL_ENV = process.env.MCP_KIT_TEST_DB_URL;
const skip = URL_ENV ? false : "set MCP_KIT_TEST_DB_URL to run";

const quiet = { log() {}, error() {} };

function challengeFor(verifier) {
  return crypto.createHash("sha256").update(verifier).digest("base64url");
}

async function setupDb() {
  const mysql = require("mysql2/promise");
  const name = `mcpkit_test_${process.pid}_${Date.now()}`;
  const admin = await mysql.createConnection(URL_ENV);
  await admin.query(`CREATE DATABASE \`${name}\` CHARACTER SET utf8mb4`);
  await admin.end();
  const u = new URL(URL_ENV);
  u.pathname = `/${name}`;
  const pool = mysql.createPool({ uri: u.toString(), multipleStatements: true, connectionLimit: 5 });
  for (const f of fs.readdirSync(path.join(__dirname, "..", "..", "sql")).sort()) {
    await pool.query(fs.readFileSync(path.join(__dirname, "..", "..", "sql", f), "utf8"));
  }
  return {
    pool,
    async drop() {
      await pool.query(`DROP DATABASE \`${name}\``);
      await pool.end();
    },
  };
}

/** A pretend host: users, server-side sessions, a bearer-guarded API. */
function fakeHost() {
  const users = new Map([
    ["1", { id: "1", name: "Owner", password: "right-pw", active: true }],
    ["2", { id: "2", name: "Clerk", password: "clerk-pw", active: true }],
  ]);
  const sessions = new Map(); // id -> { token, userId, label }
  const notes = [];
  const photos = []; // { by, noteId, type, bytes, idem }

  function bySessionToken(token) {
    for (const [id, s] of sessions) if (s.token === token) return { id, ...s };
    return null;
  }

  const hooks = {
    async createSession(userId, { label }) {
      const id = crypto.randomUUID();
      const token = crypto.randomBytes(24).toString("base64url");
      sessions.set(id, { token, userId: String(userId), label });
      return { sessionId: id, token };
    },
    async verifyToken(token) {
      const s = bySessionToken(token);
      const u = s && users.get(s.userId);
      if (!u || !u.active) return null;
      return { user: { id: u.id, name: u.name }, sessionId: s.id, userAgent: s.label };
    },
    async deleteSession(id) {
      sessions.delete(String(id));
    },
    async isUserActive(userId) {
      const u = users.get(String(userId));
      return Boolean(u && u.active);
    },
    async findSessionIdByToken(token) {
      const s = bySessionToken(token);
      return s ? s.id : null;
    },
    // The Owner (id 1) is the admin; any other signed-in user sees their own rows.
    async authorizeActivityAccess(req) {
      const h = req.headers.authorization || "";
      const v = h.startsWith("Bearer ") ? await hooks.verifyToken(h.slice(7)) : null;
      if (!v) return null;
      return v.user.id === "1" ? { scope: "all" } : { scope: "own", userId: v.user.id };
    },
    async checkLogin({ fields }) {
      const u = [...users.values()].find((x) => x.name === fields.identifier);
      if (!u || !u.active || u.password !== fields.password) return { error: "Wrong name or password." };
      return { userId: u.id };
    },
  };

  const app = express();
  app.set("trust proxy", "loopback");
  const guard = async (req, res, next) => {
    const h = req.headers.authorization || "";
    const v = h.startsWith("Bearer ") ? await hooks.verifyToken(h.slice(7)) : null;
    if (!v) return res.status(401).json({ error: "no session" });
    req.user = v.user;
    next();
  };
  app.get("/api/me", guard, (req, res) => res.json(req.user));
  app.post("/api/notes", guard, express.json(), (req, res) => {
    if (req.user.id !== "1") return res.status(403).json({ error: "owner only" });
    notes.push({ by: req.user.id, text: req.body.text });
    res.status(201).json({ id: notes.length });
  });
  // Counts what arrived; a real host would parse the multipart body.
  app.post("/api/notes/:id/photo", guard, (req, res) => {
    if (req.user.id !== "1") return res.status(403).json({ error: "owner only" });
    let bytes = 0;
    req.on("data", (c) => (bytes += c.length));
    req.on("end", () => {
      photos.push({ by: req.user.id, noteId: req.params.id, type: req.headers["content-type"], bytes, idem: req.headers["idempotency-key"] });
      res.status(201).json({ photo: photos.length });
    });
  });

  const tools = [
    defineTool({ name: "whoami", description: "The signed-in user.", handler: async (_a, { api }) => api("GET", "/api/me") }),
    defineTool({
      name: "add_note",
      description: "WRITES a note. Confirm with the user first.",
      schema: { text: z.string().min(1).max(200) },
      annotations: CREATE,
      handler: async (a, { api }) => api("POST", "/api/notes", { body: { text: a.text } }),
    }),
  ];
  // Only in a stack that turns upload links on (startStack adds it).
  const photoTool =
    defineTool({
      name: "attach_photo",
      description: "Gives a link to upload the photo of a note.",
      schema: { note_id: z.number().int() },
      annotations: UPDATE,
      handler: async (a, ctx) => ctx.uploadLink({ path: `/api/notes/${a.note_id}/photo`, label: `Photo of note ${a.note_id}` }),
    });
  return { app, hooks, users, sessions, notes, photos, tools, photoTool };
}

/** A throwaway database, the fake host on a random port, and the connector mounted on it. */
async function startStack({ wrapDb = (pool) => pool, connectorOptions = {}, mountActivity = true } = {}) {
  const db = await setupDb();
  const host = fakeHost();
  const server = await new Promise((resolve) => {
    const s = host.app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const connector = createConnector({
    db: wrapDb(db.pool),
    hooks: host.hooks,
    tools: connectorOptions.uploads ? [...host.tools, host.photoTool] : host.tools,
    server: { name: "demo", title: "Demo", instructions: "A demo." },
    api: { base },
    activity: { resolveUserName: async (id) => host.users.get(String(id))?.name },
    logger: quiet,
    ...connectorOptions,
  });
  host.app.use(connector.oauthRouter);
  host.app.use("/mcp", connector.mcpRouter);
  if (mountActivity) host.app.use("/admin/activity", connector.activityRouter);
  if (connector.uploadRouter) host.app.use("/mcp-upload", connector.uploadRouter);

  const form = (body) => ({ method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(body).toString() });
  const rpc = (token, method, params, id = 1) =>
    fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id, method, params }) });

  async function stop() {
    await new Promise((resolve) => server.close(resolve));
    await db.drop();
  }
  return { db, host, base, connector, form, rpc, stop };
}

/** Registers a client and returns helpers to connect a user and use the tokens. */
async function oauthClient({ base, form }, name = "Claude") {
  const client = await (await fetch(`${base}/oauth/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"], client_name: name }) })).json();
  const verifier = crypto.randomBytes(48).toString("base64url");
  const authParams = {
    client_id: client.client_id,
    redirect_uri: "https://claude.ai/api/mcp/auth_callback",
    response_type: "code",
    state: "st",
    code_challenge: challengeFor(verifier),
    code_challenge_method: "S256",
  };
  async function login(identifier = "Owner", password = "right-pw") {
    const ok = await fetch(`${base}/oauth/authorize`, form({ ...authParams, identifier, password, action: "password" }));
    return new URL(ok.headers.get("location")).searchParams.get("code");
  }
  const exchange = (code) => fetch(`${base}/oauth/token`, form({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: client.client_id, redirect_uri: authParams.redirect_uri }));
  async function connect(identifier, password) {
    const res = await exchange(await login(identifier, password));
    if (res.status !== 200) throw new Error(`connect failed: ${res.status} ${await res.text()}`);
    return res.json();
  }
  const refresh = (rt) => fetch(`${base}/oauth/token`, form({ grant_type: "refresh_token", refresh_token: rt, client_id: client.client_id }));
  return { client, login, exchange, connect, refresh };
}

module.exports = { skip, quiet, challengeFor, setupDb, fakeHost, startStack, oauthClient };
