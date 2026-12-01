<?php

declare(strict_types=1);

/**
 * Host side of mcp-connector-kit's HTTP hooks (createHttpHooks), for a PHP
 * app with the connector running beside it as a sidecar. Framework-free:
 * copy this file into the app and call McpHooks::serve() from one route, or
 * McpHooks::dispatch() from a controller.
 *
 * Contract (lib/httpHooks.js is the source of truth):
 *
 *   POST <base>/<hookName>      one of McpHooks::HOOKS
 *   X-MCP-Hook-Secret: <secret> compared with hash_equals
 *   body: JSON object of named arguments
 *   200 {"result": <value>}     anything else is a failure on the Node side
 *
 * Arguments and what each implementation returns. Every key listed is always
 * present (null when unknown). Ids arrive as STRINGS ("5", not 5): cast
 * before passing them to a typed function.
 *
 *   createSession        {userId, label, ip}            ['sessionId' => ..., 'token' => '...']
 *   verifyToken          {token}                        ['user' => ['id' => ..., ...], 'sessionId' => ..., 'userAgent' => ...] or null
 *                                                       (false and [] also mean "no session"). NEVER throw for a
 *                                                       bad token: a throw or a 500 is read as "host down" (503)
 *                                                       and the client is never told to reconnect.
 *   deleteSession        {sessionId}                    anything (ignored). May arrive twice for the same id (a
 *                                                       retry after a failure, or the daily purge re-ending a
 *                                                       revoked session): a missing session is a no-op,
 *                                                       not an exception. The purge call can come days later,
 *                                                       so never reuse a session id for a new session.
 *   isUserActive         {userId}                       a real bool, never 1/0 or "true"
 *   findSessionIdByToken {token}                        the session id or null (false and [] also mean null).
 *                                                       NEVER throw for a bad or unknown token: a throw or a 500
 *                                                       makes /oauth/revoke answer 503 and the client retry.
 *   checkLogin           {action, fields, ip, userAgent} ['userId' => ...] or ['error' => ..., 'step' => ..., 'notice' => ..., 'values' => [...]]
 *                                                       (null, false and [] read as an empty outcome: "bad login")
 *
 * Optional hooks. Implement one only together with createHttpHooks({ optional: ['<name>'] })
 * on the sidecar; without that it is never called.
 *
 *   tokensValidAfter        {userId}               when this user's connector grants stopped being valid
 *                                                  (password change, "log out everywhere"), or null for never.
 *                                                  Return EPOCH SECONDS ($dt->getTimestamp()) or an ISO 8601
 *                                                  string with a zone ($dt->format(DATE_ATOM)). Milliseconds,
 *                                                  0 and a zone-less 'Y-m-d H:i:s' are refused. A refresh of a
 *                                                  grant issued at or before it is refused and its session ended.
 *   authorizeActivityAccess {token, ip, userAgent} who may read the activity log through the sidecar. `token`
 *                                                  is the request's Bearer token (the caller's session token) or
 *                                                  null. Return ['scope' => 'all'] for an admin, ['scope' => 'own',
 *                                                  'userId' => ...] for a user who may see only their own rows, or
 *                                                  null to refuse. A throw refuses too.
 *
 * The other direction (this app calling the sidecar) is one request: on a
 * password change, a deactivation or "log out everywhere",
 *
 *   POST <sidecar>/internal/mcp/revokeUser   X-MCP-Hook-Secret: <secret>
 *   {"userId": "5"}                          → 200 {"result": {...}}, anything else: retry
 *
 * ends every connector grant of that user (README, "Revoking a user").
 *
 * SECURITY: this endpoint can mint a session for any user id. Never route it
 * publicly: block /internal/mcp-hooks/* at the reverse proxy (the proxy sends
 * "everything else" to this app, and that must not include this path),
 * and keep the secret out of the repo. The `ip` field is the end user's IP as
 * the sidecar saw it; trust it only because the secret authenticated the
 * sidecar.
 */
final class McpHooks
{
    public const HOOKS = ['createSession', 'verifyToken', 'deleteSession', 'isUserActive', 'findSessionIdByToken', 'checkLogin'];
    /** Served only if implemented, and called only if the sidecar asks: createHttpHooks({ optional: [...] }). */
    public const OPTIONAL_HOOKS = ['tokensValidAfter', 'authorizeActivityAccess'];
    public const SECRET_HEADER = 'X-MCP-Hook-Secret';
    public const MIN_SECRET_LENGTH = 32;

    /**
     * @param string                 $hook         last path segment
     * @param string|null            $givenSecret  the X-MCP-Hook-Secret header
     * @param string                 $secret       the configured secret
     * @param string                 $rawBody      the request body
     * @param array<string,callable> $impl         hook name => fn(array $args): mixed
     * @return array{0:int,1:array<string,mixed>}  [HTTP status, JSON body]
     */
    public static function dispatch(string $hook, ?string $givenSecret, string $secret, string $rawBody, array $impl): array
    {
        if (strlen($secret) < self::MIN_SECRET_LENGTH) {
            return [500, ['error' => 'hook secret is not configured']];
        }
        if ($givenSecret === null || !hash_equals($secret, $givenSecret)) {
            return [403, ['error' => 'forbidden']];
        }
        if (!in_array($hook, array_merge(self::HOOKS, self::OPTIONAL_HOOKS), true) || !isset($impl[$hook])) {
            return [404, ['error' => 'unknown hook']];
        }
        $args = json_decode($rawBody, true);
        if (!is_array($args)) {
            return [400, ['error' => 'body must be a JSON object']];
        }
        return [200, ['result' => $impl[$hook]($args)]];
    }

    /** Handles the current request from PHP's globals and sends the answer. */
    public static function serve(string $secret, array $impl): void
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            self::send(405, '{"error":"POST only"}');
            return;
        }
        $path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH) ?: '';
        $hook = basename($path);
        $given = $_SERVER['HTTP_X_MCP_HOOK_SECRET'] ?? null;
        try {
            [$status, $body] = self::dispatch($hook, $given, $secret, (string) file_get_contents('php://input'), $impl);
            // Encode inside the try: invalid UTF-8 in a result must become a
            // logged 500, not a half-sent answer.
            $json = self::encode($body);
        } catch (\Throwable $e) {
            error_log('[mcp-hooks] ' . $hook . ' failed: ' . get_class($e) . ': ' . $e->getMessage());
            [$status, $json] = [500, '{"error":"hook failed"}'];
        }
        self::send($status, $json);
    }

    private static function encode(array $body): string
    {
        return json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    private static function send(int $status, string $json): void
    {
        http_response_code($status);
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        echo $json;
    }
}
