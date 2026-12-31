<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\Authenticators\UserApp;
use Orbel\SignIn\Tests\IdTokens\UserIdToken;
use Orbel\SignIn\Tests\Phones\UserPhone;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class CredentialsTest extends TestCase
{
    /** @param list<string> $tables */
    #[TestWith(['google-and-devices', ['account_links', 'user_phones', 'pins', 'passkeys']], 'what opens a session')]
    #[TestWith(['google-with-mfa', ['authenticators', 'recovery_codes', 'mfa_enrollments']], 'the second proof')]
    #[TestWith(['google-and-apple', ['otps', 'user_sessions']], 'what waits')]
    public function testLeavesNothingOfAnErasedUser(string $folder, array $tables): void
    {
        $project = UserIdToken::project($folder);
        $user = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        $token = $folder === 'google-with-mfa' ? UserApp::addedTo($project)->openSession() : $project->signIn();
        self::fill($project, $user);
        $count = static fn(string $table): mixed
            => $project->column("SELECT COUNT(*) FROM {$table} WHERE user_id = '{$user}'")[0] ?? null;
        self::assertNotContains(0, array_map($count, $tables));

        $erased = $project->post("/v1/users/{$user}/erase", token: $token);

        self::assertSame(204, $erased->status);
        self::assertSame(array_fill(0, count($tables), 0), array_map($count, $tables));
    }

    public function testKeepsEverythingWhenTheProjectRefuses(): void
    {
        $project = UserIdToken::project();
        $user = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        $token = $project->signIn();
        UserIdToken::of($project)->link($token);

        $refused = $project->post("/v1/users/{$user}/erase", ['isRefused' => true], $token);

        self::assertSame('erasure_refused', $refused->code);
        self::assertSame([$user], $project->column('SELECT user_id FROM account_links'));
    }

    /** Each table that exists receives a row of this user. */
    private static function fill(AuthProject $project, string $user): void
    {
        $rows = [
            'account_links' => "'1', 'google', '1', '{$user}', '2026-12-31', NULL, NULL",
            'user_phones' => "'" . UserPhone::IVORIAN . "', '{$user}'",
            'pins' => "'1', '1', '{$user}', '1', 0, FALSE",
            'passkeys' => "'1', '1', '{$user}', 'Phone', '{}', '2026-12-31', NULL, FALSE",
            'mfa_enrollments' => "'{$user}', NULL, FALSE, NULL, NULL",
            'otps' => "'1', 'sign_in', '{$user}', '1', 0, '2027-12-31'",
        ];

        foreach (array_intersect_key($rows, array_flip(self::tablesOf($project))) as $table => $values) {
            $project->change("INSERT INTO {$table} VALUES ({$values}) ON CONFLICT DO NOTHING");
        }
    }

    /** @return list<string> */
    private static function tablesOf(AuthProject $project): array
    {
        $names = $project->column("SELECT name FROM sqlite_master WHERE type = 'table'");

        return array_values(array_map(Json::text(...), $names));
    }
}
