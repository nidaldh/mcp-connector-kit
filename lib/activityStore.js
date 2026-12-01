"use strict";

/**
 * Database side of the activity log (rules in activity.js, table in
 * sql/002_activity_log.sql). The user's name is copied into each row when it
 * is written and the table has no foreign key to users: an audit trail must
 * outlive a renamed or deleted account.
 */

const express = require("express");
const { buildListWhere, parseListFilters, resolveActivityAccess } = require("./activity");

const COLUMNS = ["event", "user_id", "session_id", "client_id", "client_name", "tool", "is_write", "outcome", "arguments", "reason", "result_excerpt", "error_message", "duration_ms", "ip"];

/**
 * @param {object} o
 * @param {{query: Function}} o.db
 * @param {Function} [o.resolveUserName]  async (userId) => string | null
 * @param {object} [o.logger]
 */
function createActivityStore({ db, resolveUserName, logger = console }) {
  async function record(entry) {
    let userName = null;
    if (resolveUserName) {
      try {
        userName = (await resolveUserName(entry.user_id)) ?? null;
      } catch {
        userName = null;
      }
    }
    const values = COLUMNS.map((c) => (entry[c] === undefined ? null : entry[c]));
    values[COLUMNS.indexOf("user_id")] = entry.user_id == null ? null : String(entry.user_id);
    await db.query(
      `INSERT INTO mcp_activity_log (${COLUMNS.join(", ")}, user_name) VALUES (${COLUMNS.map(() => "?").join(", ")}, ?)`,
      [...values, userName == null ? null : String(userName).slice(0, 255)],
    );
  }

  /** record() that never throws: a logging failure must not fail the user's request. Loud in the log instead. */
  async function recordSafe(entry) {
    try {
      await record(entry);
    } catch (err) {
      logger.error(`[mcp-activity] NOT RECORDED event=${entry && entry.event} user=${entry && entry.user_id} tool=${(entry && entry.tool) || "-"}: ${err.message}`);
    }
  }

  function parseArgs(value) {
    if (value === null || value === undefined) return null;
    if (typeof value === "object") return value;
    try {
      return JSON.parse(value);
    } catch {
      return null;
    }
  }

  /** Newest first, keyset-paged: pass the last row's id back as before_id. */
  async function list(filters) {
    const { sql, params } = buildListWhere(filters);
    const [rows] = await db.query(
      `SELECT l.id, l.created_at, l.event, l.user_id, l.user_name, l.client_name, l.tool,
              l.is_write, l.outcome, l.arguments, l.reason, l.result_excerpt, l.error_message, l.duration_ms, l.ip
       FROM mcp_activity_log l
       ${sql}
       ORDER BY l.id DESC
       LIMIT ?`,
      [...params, filters.limit + 1],
    );
    const more = rows.length > filters.limit;
    const page = more ? rows.slice(0, filters.limit) : rows;
    return {
      rows: page.map((r) => ({ ...r, id: Number(r.id), is_write: Boolean(r.is_write), arguments: parseArgs(r.arguments) })),
      next_before_id: more ? Number(page[page.length - 1].id) : null,
    };
  }

  /** Deletes rows older than `days`. Not run automatically: an audit trail's retention is the host's call. */
  async function purgeOlderThan(days) {
    const n = Number.parseInt(days, 10);
    if (!Number.isFinite(n) || n < 1) throw new Error("purgeOlderThan: days must be a positive integer");
    const [result] = await db.query("DELETE FROM mcp_activity_log WHERE created_at < NOW() - INTERVAL ? DAY", [n]);
    return result.affectedRows || 0;
  }

  async function send(res, filters) {
    try {
      res.set("Cache-Control", "no-store");
      return res.json(await list(filters));
    } catch (err) {
      logger.error("[mcp-activity] list failed:", err.message);
      return res.status(500).json({ error: "Internal server error." });
    }
  }

  /**
   * GET / → the log as JSON (query: user_id, tool, event, outcome,
   * writes_only=1, from/to YYYY-MM-DD, limit ≤200, before_id).
   *
   * Legacy: this router has NO access check of its own and must sit behind
   * the host's admin guard. Prefer guardedRouter().
   */
  function router() {
    const r = express.Router();
    r.get("/", (req, res) => send(res, parseListFilters(req.query)));
    return r;
  }

  /**
   * The same listing behind `authorize(req)`, the host's
   * authorizeActivityAccess hook (activity.resolveActivityAccess reads its
   * answer). Cannot be built without it. Refused → 403. A hook that throws →
   * 503: nothing is read. A caller with scope "own" gets only their own rows,
   * whatever user_id the query asks for.
   */
  function guardedRouter({ authorize } = {}) {
    if (typeof authorize !== "function") throw new Error("mcp-connector-kit: guardedRouter needs authorize(req), the authorizeActivityAccess hook");
    const r = express.Router();
    r.get("/", async (req, res) => {
      res.set("Cache-Control", "no-store");
      let access;
      try {
        access = resolveActivityAccess(await authorize(req));
      } catch (err) {
        logger.error("[mcp-activity] authorizeActivityAccess failed:", err.message);
        res.set("Retry-After", "5");
        return res.status(503).json({ error: "Service unavailable, try again." });
      }
      if (!access) return res.status(403).json({ error: "Forbidden." });
      const filters = parseListFilters(req.query);
      // After parsing, so nothing in the query can widen it.
      if (!access.all) filters.userId = access.userId;
      return send(res, filters);
    });
    return r;
  }

  return { record, recordSafe, list, purgeOlderThan, router, guardedRouter };
}

module.exports = { createActivityStore, COLUMNS };
