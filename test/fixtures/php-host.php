<?php

declare(strict_types=1);

// Router script for `php -S`: examples/php/McpHooks.php with fake hook
// implementations, so test/php.test.js can check the contract against PHP's
// real JSON encoder.

require __DIR__ . '/../../examples/php/McpHooks.php';

McpHooks::serve((string) getenv('MCP_HOOK_SECRET'), [
    'createSession' => fn (array $a) => ['sessionId' => 's-' . $a['userId'], 'token' => 'tok-' . $a['userId'] . '-' . $a['label']],
    'verifyToken' => fn (array $a) => match ($a['token']) {
        'good' => ['user' => ['id' => 5, 'name' => 'سارة', 'roles' => []], 'sessionId' => 9, 'userAgent' => null],
        'false' => false, // a common PHP habit for "not found"
        'latin1' => ['user' => ['id' => 1, 'name' => "\xB1"]], // invalid UTF-8 from a legacy table
        default => null,
    },
    'deleteSession' => fn (array $a) => null,
    'isUserActive' => fn (array $a) => $a['userId'] === '5',
    'findSessionIdByToken' => fn (array $a) => $a['token'] === 'good' ? 9 : null,
    'tokensValidAfter' => fn (array $a) => match ($a['userId']) {
        '5' => (new DateTimeImmutable('2027-01-15T08:00:00+00:00'))->getTimestamp(),
        'ms' => 1800000000000, // a host that answers in milliseconds
        default => null,
    },
    'authorizeActivityAccess' => fn (array $a) => match ($a['token']) {
        'admin' => ['scope' => 'all'],
        'clerk' => ['scope' => 'own', 'userId' => 7],
        default => null,
    },
    'checkLogin' => function (array $a) {
        if (($a['fields']['password'] ?? null) === 'pw') {
            return ['userId' => 5];
        }
        if ($a['action'] === 'send_otp') {
            return ['step' => 'otp', 'notice' => 'sent to ' . ($a['userAgent'] ?? '?'), 'values' => []];
        }
        return ['userId' => null, 'error' => 'bad login', 'values' => ['identifier' => $a['fields']['identifier'] ?? '']];
    },
]);
