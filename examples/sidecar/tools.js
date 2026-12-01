"use strict";

// The host's tools. Each one calls an existing route of the host app through
// ctx.api (the user's own token, the host's own guards). Replace these.

const { z } = require("zod");
const { defineTool, clean } = require("mcp-connector-kit");

module.exports = [
  defineTool({
    name: "whoami",
    title: "Who am I",
    description: "The signed-in user: name, role and permissions. Call first if unsure what this user may do.",
    handler: async (_a, { api }) => api("GET", "/api/me"),
  }),
  defineTool({
    name: "search_items",
    title: "Search items",
    description: "Find items by name.",
    schema: { q: z.string().min(1).max(100), limit: z.number().int().min(1).max(50).optional() },
    handler: async (a, { api }) => api("GET", "/api/items", { query: clean(a) }),
  }),
];
