<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class DeliveredUsersTest extends TestCase
{
    private const string MFA = <<<'PHP'
        <?php
        use Orbel\SignIn\SignInMethod;
        SignInMethod::mfa();
        PHP;

    private const string ACTION = <<<'PHP'
        <?php
        namespace App\Doors\Application;
        final readonly class OpenDoor
        {
            public function run(\Orbel\Application\Caller $caller): void {}
        }
        PHP;

    private const string ROUTES = <<<'PHP'
        <?php
        use App\Doors\Application\OpenDoor;
        use App\Users\Application\AdminOnly;
        use App\Users\Application\TeamOnly;
        use Orbel\Routing\Route;
        Route::post('/v1/team-doors', OpenDoor::class, 204)->guard(TeamOnly::class);
        Route::post('/v1/admin-doors', OpenDoor::class, 204)->guard(AdminOnly::class);
        PHP;

    private const string TEST = <<<'PHP'
        <?php
        namespace App\Tests\Doors;
        use App\Users\Application\CreateUser;
        use App\Users\Application\SuspendUser;
        use Orbel\Testing\TestProject;
        final class OpenDoorTest extends \PHPUnit\Framework\TestCase
        {
            #[\PHPUnit\Framework\Attributes\TestWith(['member', 403, 403])]
            #[\PHPUnit\Framework\Attributes\TestWith(['team', 204, 403])]
            #[\PHPUnit\Framework\Attributes\TestWith(['admin', 204, 204])]
            public function testAsksTheRole(string $role, int $ofTheTeam, int $ofTheAdmins): void
            {
                $api = new TestProject();
                $id = $api->run(CreateUser::class, email: 'ada@example.com', role: $role)->id->value;
                self::assertSame($ofTheTeam, $api->as($id)->post('/v1/team-doors')->status);
                self::assertSame($ofTheAdmins, $api->as($id)->post('/v1/admin-doors')->status);
                $api->run(SuspendUser::class, userId: $id);
                self::assertSame(403, $api->as($id)->post('/v1/team-doors')->status);
            }
        }
        PHP;

    private const string OTPS = <<<'PHP'
        <?php
        use Orbel\SignIn\SignInMethod;
        SignInMethod::emailOtp();
        PHP;

    private const string COUNT = <<<'PHP'
        <?php
        namespace App\Tests\Users;
        use App\Users\Application\CreateUser;
        use Orbel\Observability\Metrics\Metric;
        use Orbel\Observability\Metrics\Metrics;
        use Orbel\Testing\TestProject;
        final class OtpTimeTest extends \PHPUnit\Framework\TestCase
        {
            public function testAsksTheDatabaseAsMuch(): void
            {
                $api = new TestProject();
                $api->run(CreateUser::class, email: 'ada@example.com', role: 'member');
                $api->post('/v1/otps', ['email' => 'first@example.com']);
                $start = self::statements();
                self::assertSame(202, $api->post('/v1/otps', ['email' => 'nobody@example.com'])->status);
                $ofNobody = self::statements() - $start;
                self::assertSame(202, $api->post('/v1/otps', ['email' => 'ada@example.com'])->status);
                self::assertSame($ofNobody, self::statements() - $start - $ofNobody);
            }

            private static function statements(): int
            {
                $samples = array_merge(...array_map(
                    static fn($family): array => $family->getSamples(),
                    Metrics::ofTheProgram()->samples(),
                ));
                $name = Metric::StatementDuration->value . '_count';

                return array_sum(array_map(
                    static fn($sample): int => $sample->getName() === $name ? (int) $sample->getValue() : 0,
                    $samples,
                ));
            }
        }
        PHP;

    private const string PASSKEYS = <<<'PHP'
        <?php
        use Orbel\SignIn\SignInMethod;
        SignInMethod::emailOtp();
        SignInMethod::passkey();
        PHP;

    private const string PASSKEY = <<<'SQL'
        INSERT INTO users (id, email, role, is_suspended, version)
        VALUES ('01900000-0000-7000-8000-000000000001', 'ada@example.com', 'member', FALSE, 1);
        INSERT INTO passkeys (id, credential_hash, user_id, name, record, created_at, was_mfa_asked)
        VALUES ('01900000-0000-7000-8000-000000000002', '1', '01900000-0000-7000-8000-000000000001', 'Thief', '{}',
            '2026-12-31 00:00:00.000', FALSE);
        SQL;

    private const string THIEF = <<<'PHP'
        <?php
        namespace App\Tests\Users;
        use App\Users\Application\SetTemporaryPassword;
        use Orbel\Testing\TestProject;
        final class ThiefTest extends \PHPUnit\Framework\TestCase
        {
            public function testLosesThePasskey(): void
            {
                $api = new TestProject();
                $id = '01900000-0000-7000-8000-000000000001';
                self::assertCount(1, $api->as($id)->get('/v1/passkeys')->body['items']);
                $api->run(SetTemporaryPassword::class, userId: $id);
                self::assertCount(0, $api->as($id)->get('/v1/passkeys')->body['items']);
            }
        }
        PHP;

    public function testAskTheDatabaseAsMuchWhenNobodyHasThisEmail(): void
    {
        $project = new DeliveredProject();
        $project->write('src/Users/EntryPoints/SignInMethods.php', self::OTPS);
        $project->write('tests/Users/OtpTimeTest.php', self::COUNT);

        self::assertStringContainsString('OK (1 test, ', $project->runTests('tests/Users/OtpTimeTest.php'));
    }

    public function testEndThePasskeysOfAThiefWithATemporaryPassword(): void
    {
        $project = new DeliveredProject();
        $project->write('src/Users/EntryPoints/SignInMethods.php', self::PASSKEYS);
        $project->write('tests/Users/ThiefTest.php', self::THIEF);
        $project->write('migrations/20270101_000001_add_a_passkey.sql', self::PASSKEY);

        foreach (['create_passkeys.sql', 'create_passkey_challenges.sql'] as $table) {
            $stub = (string) file_get_contents(__DIR__ . "/../stubs/{$table}");
            $project->write("migrations/20270101_000000_{$table}", $stub);
        }

        self::assertStringContainsString('OK (1 test, ', $project->runTests('tests/Users/ThiefTest.php'));
    }

    public function testPassTheirOwnTestsInANewProject(): void
    {
        self::assertMatchesRegularExpression('/^OK \(\d+ tests, /m', new DeliveredProject()->runTests());
    }

    public function testPassTheirOwnTestsWhenTheProjectAsksForTheMfa(): void
    {
        $project = new DeliveredProject();
        $project->write('src/Users/EntryPoints/SignInMethods.php', self::MFA);

        foreach ((array) glob(AuthProject::FOLDER . '/mfa/migrations/*.sql') as $table) {
            $project->write('migrations/' . basename((string) $table), (string) file_get_contents((string) $table));
        }

        self::assertMatchesRegularExpression('/^OK \(\d+ tests, /m', $project->runTests());
    }

    #[TestWith(['user_created', 'CreateUserTest'])]
    #[TestWith(['user_suspended', 'SuspendUserTest'])]
    #[TestWith(['user_resumed', 'SuspendUserTest'])]
    #[TestWith(['authn_password_change', 'SetTemporaryPasswordTest'])]
    public function testNoteWhoChangedWhichUser(string $event, string $test): void
    {
        $shown = new DeliveredProject()->runTests("tests/Users/{$test}.php");

        $who = '"user.id":"system","user.target.id":"[^"]{36}"';
        self::assertMatchesRegularExpression("/\"{$event}\".*{$who}/", $shown);
        self::assertStringNotContainsString('ada@example.com', $shown);
    }

    public function testCloseARouteToTheOtherRolesAndToSuspendedUsers(): void
    {
        $project = new DeliveredProject();
        $project->write('src/Doors/Application/OpenDoor.php', self::ACTION);
        $project->write('src/Doors/EntryPoints/DoorRoutes.php', self::ROUTES);
        $project->write('tests/Doors/OpenDoorTest.php', self::TEST);

        self::assertStringContainsString('OK (3 tests, ', $project->runTests('tests/Doors'));
    }
}
