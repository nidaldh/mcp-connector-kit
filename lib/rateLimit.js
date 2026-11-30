"use strict";

/**
 * In-memory fixed-window rate limiter keyed by client IP: light abuse
 * protection for the public OAuth endpoints, enough for one process. With
 * several replicas, pass your own limiter factory as `rateLimit` to
 * createConnector. Relies on req.ip, so set Express `trust proxy` behind a proxy.
 */
function memoryRateLimit({ windowMs = 60_000, max = 30 } = {}) {
  const hits = new Map();
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of hits) if (entry.resetAt <= now) hits.delete(key);
  }, windowMs);
  if (sweep.unref) sweep.unref();

  return function rateLimit(req, res, next) {
    const key = req.ip || (req.socket && req.socket.remoteAddress) || "unknown";
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }
    if (entry.count >= max) return res.status(429).json({ error: "Too many requests." });
    entry.count += 1;
    return next();
  };
}

module.exports = { memoryRateLimit };
