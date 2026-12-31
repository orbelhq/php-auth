<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Application\Caller;
use Orbel\Application\Json;
use Orbel\Clock\SystemClock;
use Orbel\SignIn\Authenticators\Authenticators;
use Orbel\SignIn\AuthKeys;
use Orbel\SignIn\NewEnrollmentCode;
use Orbel\SignIn\ResetMfa;
use Orbel\SignIn\Tests\Authenticators\UserApp;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;
use RuntimeException;

#[RunTestsInSeparateProcesses]
final class ResetMfaTest extends TestCase
{
    public function testAsksTheCodeOfTheTeamForAnotherApplication(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        UserApp::addedTo($project)->openSession();

        $code = self::reset($project);

        self::assertSame('wrong_enrollment_code', UserApp::addedTo($project)->added->code);
        self::assertSame(201, UserApp::addedTo($project, $code)->added->status);
    }

    public function testRemovesTheApplicationAndItsRecoveryCodes(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $app = UserApp::addedTo($project);
        $app->openSession();

        self::reset($project);

        self::assertSame('wrong_code', $app->signIn($app->code(steps: 1))->code);
        self::assertSame([0], $project->column('SELECT COUNT(*) FROM recovery_codes'));
    }

    public function testEndsTheSessions(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $token = UserApp::addedTo($project)->openSession();
        $project->clock->advance('1 second');

        self::reset($project);

        self::assertSame(401, $project->post('/v1/pins', ['pin' => '4826'], $token)->status);
    }

    public function testLeavesATraceOfWhoDidIt(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $database = new AuthDatabase($project);

        $code = $database->transaction->run(static fn(): string => self::resetByGrace($database)->enrollmentCode);

        $trace = '"user.id":"grace","user.target.id":"ada","client.address":"203.0.113.7"';
        self::assertSame(1, $project->logs->count('user_mfa_reset'));
        self::assertStringContainsString($trace, $project->logs->text());
        self::assertStringNotContainsString($code, $project->logs->text());
    }

    public function testLeavesNoTraceOfAResetThatFails(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $database = new AuthDatabase($project);

        try {
            $database->transaction->run(static function () use ($database): never {
                self::resetByGrace($database);

                throw new RuntimeException('The database is full.');
            });
        } catch (RuntimeException) {
            self::assertSame(0, $project->logs->count('user_mfa_reset'));
        }
    }

    public function testRefusesAUserWhoDoesNotExist(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));

        self::assertSame(404, $project->post('/v1/users/0197f1c2-0000-7000-8000-000000000000/reset-mfa')->status);
    }

    private static function resetByGrace(AuthDatabase $database): NewEnrollmentCode
    {
        $authenticators = new Authenticators(
            $database->transaction,
            AuthKeys::of(AuthProject::KEY)->secretsFor('auth secrets'),
        );
        $action = new ResetMfa(
            $database->transaction,
            $authenticators,
            new ForgivingUsers(),
            $database->sessionsFor(ResetMfa::class),
        );

        return $action->run(new Caller(new SystemClock()->now(), 'grace', '203.0.113.7'), 'ada');
    }

    private static function reset(AuthProject $project): string
    {
        $id = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        $answer = $project->post("/v1/users/{$id}/reset-mfa");
        $project->clock->advance('1 second');

        return Json::text($answer->body['enrollmentCode'] ?? '');
    }
}
