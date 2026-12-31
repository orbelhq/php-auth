<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Application\Caller;
use Orbel\Application\Json;
use Orbel\Clock\SystemClock;
use Orbel\Security\CallerCheck;
use Orbel\Security\WrongCredentials;
use Orbel\SignIn\ChangePassword;
use Orbel\SignIn\ChangePasswordInput;
use Orbel\SignIn\PasswordChange;
use PHPUnit\Framework\TestCase;

final class ChangePasswordTest extends TestCase
{
    private const string NEW_PASSWORD = 'marble-lantern-77';

    public function testChangesThePasswordAndEndsTheSessions(): void
    {
        $project = new AuthProject();
        $token = $project->signIn();

        self::assertSame(204, self::change($project, $token, self::NEW_PASSWORD));
        self::assertSame(401, self::change($project, $token, self::NEW_PASSWORD));
        $project->clock->advance('1 second');
        self::assertSame('', $project->signIn());
        self::assertNotSame('', $project->signIn(self::NEW_PASSWORD));
    }

    public function testKeepsTheSessionWhenThePasswordIsWeak(): void
    {
        $project = new AuthProject();
        $token = $project->signIn();

        self::assertSame(422, self::change($project, $token, 'eleven char'));
        self::assertSame(204, self::change($project, $token, self::NEW_PASSWORD));
    }

    public function testRemembersThatAMailboxOpenedTheSession(): void
    {
        $project = new AuthProject();
        $opened = $project->post('/v1/otp-sessions', $project->receiveCode('/v1/otps')->fields());

        self::change($project, Json::text($opened->body['token'] ?? ''), self::NEW_PASSWORD);

        self::assertSame([1], $project->column('SELECT is_password_by_email FROM mfa_enrollments'));
    }

    public function testKnowsAUserWhoGaveTheOldPassword(): void
    {
        $project = new AuthProject();

        self::change($project, $project->signIn(), self::NEW_PASSWORD);

        self::assertSame([0], $project->column('SELECT is_password_by_email FROM mfa_enrollments'));
    }

    /** Somebody else holds the old session, and the user ends it while the new password is being hashed. */
    public function testRefusesARequestThatBeganBeforeTheEndOfTheSessions(): void
    {
        $database = new AuthDatabase(new AuthProject());
        $sessions = $database->sessionsFor(ChangePassword::class);
        $callers = new CallerCheck(new SystemClock(), null);
        $users = new PasswordChange(new ForgivingUsers(), []);
        $change = new ChangePassword($database->transaction, $users, $sessions, $callers);
        $caller = new Caller(new SystemClock()->now(), 'ada');
        $database->transaction->run(static fn() => $sessions->endAll('ada'));
        $input = new ChangePasswordInput();
        [$input->newPassword, $input->authorization] = [self::NEW_PASSWORD, ''];

        $this->expectException(WrongCredentials::class);

        $change->run($caller, $input);
    }

    private static function change(AuthProject $project, string $token, string $password): int
    {
        return $project->post('/v1/password/change', ['newPassword' => $password], $token)->status;
    }
}
