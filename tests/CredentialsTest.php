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
        [$user, $token] = self::filled($project);
        self::assertNotContains(0, self::countsOf($project, $tables, $user));

        $erased = $project->post("/v1/users/{$user}/erase", token: $token);

        self::assertSame(204, $erased->status);
        self::assertSame(array_fill(0, count($tables), 0), self::countsOf($project, $tables, $user));
    }

    /** @param list<string> $tables */
    #[TestWith(
        ['google-and-devices', ['account_links', 'user_phones', 'pins', 'passkeys', 'passkey_challenges']],
        'what opens a session',
    )]
    #[TestWith(['google-with-mfa', ['authenticators', 'recovery_codes']], 'the second proof')]
    public function testErasesWhatALineThatLeftTheProjectHadKept(string $name, array $tables): void
    {
        $folder = UserIdToken::folder($name);
        $project = new AuthProject(UserIdToken::SETTINGS, $folder);
        [$user, $token] = self::filled($project);
        $kept = self::countsOf($project, $tables, $user);

        $erased = self::withoutItsLines($project, $folder)->post("/v1/users/{$user}/erase", token: $token);

        self::assertNotContains(0, $kept);
        self::assertSame(204, $erased->status);
        self::assertSame(array_fill(0, count($tables), 0), self::countsOf($project, $tables, $user));
    }

    public function testErasesAUserWhenTheProjectRemovedATableToo(): void
    {
        $folder = UserIdToken::folder('google-and-devices');
        $project = new AuthProject(UserIdToken::SETTINGS, $folder);
        [$user, $token] = self::filled($project);
        $project->change('DROP TABLE pins');

        $erased = self::withoutItsLines($project, $folder)->post("/v1/users/{$user}/erase", token: $token);

        self::assertSame(204, $erased->status);
        self::assertSame([0], self::countsOf($project, ['user_phones'], $user));
    }

    public function testErasesWhatATableMadeForOneDatabaseHadKept(): void
    {
        $folder = UserIdToken::folder('google-and-devices');

        foreach ((array) glob("{$folder}/migrations/*_create_pins.sql") as $file) {
            rename((string) $file, str_replace('.sql', '.sqlite.sql', (string) $file));
        }

        $project = new AuthProject(UserIdToken::SETTINGS, $folder);
        [$user, $token] = self::filled($project);

        self::withoutItsLines($project, $folder)->post("/v1/users/{$user}/erase", token: $token);

        self::assertSame([0], self::countsOf($project, ['pins'], $user));
    }

    public function testLeavesATableOfTheProjectThatHasTheSameName(): void
    {
        $folder = UserIdToken::folder('google-with-mfa');
        file_put_contents("{$folder}/migrations/20270101_000000_add_pins.sql", 'CREATE TABLE pins (place BIGINT);');
        $project = new AuthProject(UserIdToken::SETTINGS, $folder);
        $project->change('INSERT INTO pins VALUES (1)');
        $user = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        $token = UserApp::addedTo($project)->openSession();

        $erased = $project->post("/v1/users/{$user}/erase", token: $token);

        self::assertSame(204, $erased->status);
        self::assertCount(1, $project->column('SELECT place FROM pins'));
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

    /** @return array{string, string} the user, of whom each table keeps something, and the token of a session */
    private static function filled(AuthProject $project): array
    {
        $user = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        $hasApps = in_array('authenticators', self::tablesOf($project), true);
        $token = $hasApps ? UserApp::addedTo($project)->openSession() : $project->signIn();
        self::fill($project, $user);

        return [$user, $token];
    }

    private static function withoutItsLines(AuthProject $project, string $folder): AuthProject
    {
        file_put_contents("{$folder}/src/Users/EntryPoints/SignInMethods.php", '<?php');

        return new AuthProject([...UserIdToken::SETTINGS, 'DATABASE_URL' => $project->database], $folder);
    }

    /**
     * @param list<string> $tables
     * @return list<mixed>
     */
    private static function countsOf(AuthProject $project, array $tables, string $user): array
    {
        return array_map(static fn(string $table): mixed
            => $project->column("SELECT COUNT(*) FROM {$table} WHERE user_id = '{$user}'")[0] ?? null, $tables);
    }

    /** Each table that exists receives a row of this user. */
    private static function fill(AuthProject $project, string $user): void
    {
        $rows = [
            'account_links' => "'1', 'google', '1', '{$user}', '2026-12-31', NULL, NULL",
            'user_phones' => "'" . UserPhone::IVORIAN . "', '{$user}'",
            'pins' => "'1', '1', '{$user}', '1', 0, FALSE",
            'passkeys' => "'1', '1', '{$user}', 'Phone', '{}', '2026-12-31', NULL, FALSE",
            'passkey_challenges' => "'1', '1', '{$user}', '2027-12-31'",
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
