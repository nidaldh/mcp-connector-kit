"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const core = require("../lib/oauthCore");

function challengeFor(verifier) {
  return crypto.createHash("sha256").update(verifier).digest("base64url");
}

test("verifyPkce accepts the S256 pair and rejects anything else", () => {
  const verifier = core.randomToken(48); // 64 chars, base64url ⊂ RFC 7636 alphabet
  const challenge = challengeFor(verifier);
  assert.equal(core.verifyPkce(verifier, challenge), true);
  assert.equal(core.verifyPkce(verifier + "x", challenge), false);
  const last = challenge.at(-1) === "A" ? "B" : "A"; // a fixed "A" equals the real last char 1 time in 16
  assert.equal(core.verifyPkce(verifier, challenge.slice(0, -1) + last), false);
  // plain method (verifier === challenge) must not pass
  assert.equal(core.verifyPkce(verifier, verifier), false);
  // too short a verifier
  assert.equal(core.verifyPkce("short", challengeFor("short")), false);
  assert.equal(core.verifyPkce(undefined, challenge), false);
});

test("redirect URIs: https anywhere, http only on loopback, no fragments or credentials", () => {
  assert.equal(core.isAllowedRedirectUri("https://claude.ai/api/mcp/auth_callback"), true);
  assert.equal(core.isAllowedRedirectUri("https://chatgpt.com/connector_platform_oauth_redirect"), true);
  assert.equal(core.isAllowedRedirectUri("http://localhost:6274/oauth/callback"), true);
  assert.equal(core.isAllowedRedirectUri("http://127.0.0.1:33418/cb"), true);
  assert.equal(core.isAllowedRedirectUri("http://evil.example/cb"), false);
  assert.equal(core.isAllowedRedirectUri("https://x.example/cb#frag"), false);
  assert.equal(core.isAllowedRedirectUri("https://user:pw@x.example/cb"), false);
  assert.equal(core.isAllowedRedirectUri("javascript:alert(1)"), false);
  assert.equal(core.isAllowedRedirectUri("not a url"), false);
});

test("parseRegistration validates RFC 7591 bodies", () => {
  assert.equal(core.parseRegistration({}).ok, false);
  assert.equal(core.parseRegistration({ redirect_uris: [] }).ok, false);
  assert.equal(core.parseRegistration({ redirect_uris: ["http://evil.example/cb"] }).ok, false);
  assert.equal(
    core.parseRegistration({ redirect_uris: ["https://claude.ai/cb"], token_endpoint_auth_method: "client_secret_basic" }).ok,
    false,
  );
  const ok = core.parseRegistration({
    redirect_uris: ["https://claude.ai/cb", "https://claude.ai/cb"],
    client_name: "  Claude  ",
    token_endpoint_auth_method: "none",
  });
  assert.deepEqual(ok, { ok: true, value: { redirect_uris: ["https://claude.ai/cb"], client_name: "Claude" } });
});

test("checkAuthorizeRequest never redirects for a bad client or redirect_uri", () => {
  const client = { client_id: "c", redirect_uris: ["https://claude.ai/cb"] };
  const challenge = challengeFor(core.randomToken(48));
  const good = { client_id: "c", redirect_uri: "https://claude.ai/cb", response_type: "code", code_challenge: challenge, code_challenge_method: "S256" };

  assert.deepEqual(core.checkAuthorizeRequest(good, client), { ok: true });
  assert.ok(core.checkAuthorizeRequest(good, null).fatal);
  assert.ok(core.checkAuthorizeRequest({ ...good, redirect_uri: "https://claude.ai/other" }, client).fatal);
  assert.equal(core.checkAuthorizeRequest({ ...good, response_type: "token" }, client).error, "unsupported_response_type");
  assert.equal(core.checkAuthorizeRequest({ ...good, code_challenge_method: "plain" }, client).error, "invalid_request");
  assert.equal(core.checkAuthorizeRequest({ ...good, code_challenge: undefined }, client).error, "invalid_request");
});

test("buildRedirect keeps existing query params and skips nulls", () => {
  const url = core.buildRedirect("https://claude.ai/cb?x=1", { code: "abc", state: undefined, iss: "https://api.atadjo.com" });
  const u = new URL(url);
  assert.equal(u.searchParams.get("x"), "1");
  assert.equal(u.searchParams.get("code"), "abc");
  assert.equal(u.searchParams.has("state"), false);
});

test("discovery documents point at the same origin", () => {
  const origin = core.publicOrigin({ envOrigin: "https://api.atadjo.com/", protocol: "http", host: "x" });
  assert.equal(origin, "https://api.atadjo.com");
  assert.equal(core.publicOrigin({ protocol: "https", host: "api.example" }), "https://api.example");

  const as = core.authorizationServerMetadata(origin);
  assert.equal(as.issuer, origin);
  assert.deepEqual(as.code_challenge_methods_supported, ["S256"]);
  assert.equal(as.registration_endpoint, `${origin}/oauth/register`);

  const pr = core.protectedResourceMetadata(origin);
  assert.equal(pr.resource, `${origin}/mcp`);
  assert.deepEqual(pr.authorization_servers, [origin]);
});

test("sha256Hex is stable and 64 hex chars", () => {
  assert.match(core.sha256Hex("x"), /^[0-9a-f]{64}$/);
  assert.equal(core.sha256Hex("x"), core.sha256Hex("x"));
});

test("validAfterSeconds reads a Date, epoch seconds or an ISO time with a zone, and refuses anything ambiguous", () => {
  const t = 1_800_000_000;
  assert.equal(core.validAfterSeconds(null), null);
  assert.equal(core.validAfterSeconds(undefined), null);
  assert.equal(core.validAfterSeconds(t), t);
  assert.equal(core.validAfterSeconds(t + 0.7), t);
  assert.equal(core.validAfterSeconds(new Date(t * 1000 + 300)), t);
  assert.equal(core.validAfterSeconds("2027-01-15T08:00:00Z"), 1800000000);
  assert.equal(core.validAfterSeconds("2027-01-15T11:00:00.250+03:00"), 1800000000);
  // milliseconds would read as a date far in the future and lock everyone out; seconds read as
  // milliseconds would read as 1970 and refuse nobody. Neither may pass quietly.
  assert.throws(() => core.validAfterSeconds(t * 1000), /tokensValidAfter/);
  assert.throws(() => core.validAfterSeconds(0), /tokensValidAfter/);
  assert.throws(() => core.validAfterSeconds(1_800_000), /tokensValidAfter/);
  assert.throws(() => core.validAfterSeconds("2027-01-15 08:00:00"), /tokensValidAfter/, "no zone: whose clock?");
  assert.throws(() => core.validAfterSeconds("2027-01-15T08:00:00"), /tokensValidAfter/);
  assert.throws(() => core.validAfterSeconds("1800000000"), /tokensValidAfter/);
  assert.throws(() => core.validAfterSeconds(new Date("nope")), /tokensValidAfter/);
  assert.throws(() => core.validAfterSeconds(true), /tokensValidAfter/);
  assert.throws(() => core.validAfterSeconds({}), /tokensValidAfter/);
});

test("issuedAfter: a grant from the same second as the cut-off is refused, and so is one with no known time", () => {
  assert.equal(core.issuedAfter(100, null), true);
  assert.equal(core.issuedAfter(101, 100), true);
  assert.equal(core.issuedAfter(100, 100), false);
  assert.equal(core.issuedAfter(99, 100), false);
  assert.equal(core.issuedAfter(NaN, 100), false);
  assert.equal(core.issuedAfter(undefined, 100), false);
  assert.equal(core.issuedAfter(null, 100), false);
});

// ---- allowedRedirectHosts ---------------------------------------------------

test("normalizeAllowedRedirectHosts: absent is null, a list is lowercased, anything else throws", () => {
  assert.equal(core.normalizeAllowedRedirectHosts(undefined), null);
  assert.equal(core.normalizeAllowedRedirectHosts(null), null);
  assert.deepEqual([...core.normalizeAllowedRedirectHosts(["Claude.AI", " chatgpt.com ", "localhost", "[::1]"])], ["claude.ai", "chatgpt.com", "localhost", "[::1]"]);
  for (const bad of [[], "claude.ai", ["https://claude.ai"], ["claude.ai/x"], [""], [5]]) {
    assert.throws(() => core.normalizeAllowedRedirectHosts(bad), /allowedRedirectHosts/);
  }
});

test("parseRegistration with allowedRedirectHosts refuses any other host, exact host match only", () => {
  const policy = { allowedRedirectHosts: core.normalizeAllowedRedirectHosts(["claude.ai", "localhost"]) };
  assert.equal(core.parseRegistration({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }, policy).ok, true);
  assert.equal(core.parseRegistration({ redirect_uris: ["http://localhost:6274/cb"] }, policy).ok, true);
  for (const uri of ["https://evil.example/cb", "https://claude.ai.evil.example/cb", "https://sub.claude.ai/cb", "http://127.0.0.1/cb"]) {
    assert.equal(core.parseRegistration({ redirect_uris: [uri] }, policy).ok, false, uri);
  }
  // One bad URI fails the whole registration.
  assert.equal(core.parseRegistration({ redirect_uris: ["https://claude.ai/cb", "https://evil.example/cb"] }, policy).ok, false);
  // Without the option, behaviour is unchanged.
  assert.equal(core.parseRegistration({ redirect_uris: ["https://evil.example/cb"] }).ok, true);
});

test("checkAuthorizeRequest with allowedRedirectHosts refuses a client registered before the list (fatal, no redirect)", () => {
  const client = { client_id: "c", redirect_uris: ["https://evil.example/cb"] };
  const params = { client_id: "c", redirect_uri: "https://evil.example/cb", code_challenge_method: "S256", code_challenge: "a".repeat(43) };
  assert.deepEqual(core.checkAuthorizeRequest(params, client), { ok: true });
  const policy = { allowedRedirectHosts: core.normalizeAllowedRedirectHosts(["claude.ai"]) };
  assert.deepEqual(core.checkAuthorizeRequest(params, client, policy), { ok: false, fatal: "redirect_mismatch" });
});
