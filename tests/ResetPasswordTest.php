<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use PHPUnit\Framework\TestCase;

final class ResetPasswordTest extends TestCase
{
    private const string NEW_PASSWORD = 'marble-lantern-77';

    public function testChangesThePasswordAndEndsTheSessions(): void
    {
        $project = new AuthProject();
        $token = $project->signIn();
        $toSignIn = $project->receiveCode('/v1/otps');

        $answer = self::reset($project, $project->receiveCode('/v1/password/forgot'), self::NEW_PASSWORD);

        self::assertSame(204, $answer);
        self::assertSame(401, $project->post('/v1/email/change', ['email' => 'a@example.com'], $token)->status);
        self::assertSame(401, $project->post('/v1/otp-sessions', $toSignIn->fields())->status);
        $project->clock->advance('1 second');
        self::assertSame('', $project->signIn());
        self::assertNotSame('', $project->signIn(self::NEW_PASSWORD));
    }

    public function testKeepsTheCodeWhenThePasswordIsWeak(): void
    {
        $project = new AuthProject();
        $code = $project->receiveCode('/v1/password/forgot');

        self::assertSame(422, self::reset($project, $code, 'qwerty123456'));
        self::assertSame(204, self::reset($project, $code, self::NEW_PASSWORD));
        $again = $project->post('/v1/password/reset', [...$code->fields(), 'newPassword' => self::NEW_PASSWORD]);
        self::assertSame([401, 'wrong_code'], [$again->status, $again->code]);
    }

    public function testDoesNotSayThatNobodyHasThisEmail(): void
    {
        $project = new AuthProject();

        $answer = $project->post('/v1/password/forgot', ['email' => 'nobody@example.com']);

        self::assertSame([202, ['id', 'expiresAt'], ''], [
            $answer->status,
            array_keys($answer->body),
            $project->messages(),
        ]);
    }

    public function testLetsTheUserInWhileSomebodyAttacksTheAccount(): void
    {
        $project = new AuthProject(['SIGN_INS_PER_IP' => '1000']);
        $code = $project->receiveCode('/v1/password/forgot');

        $project->attack();
        self::assertSame('', $project->signIn());
        self::reset($project, $code, self::NEW_PASSWORD);
        $project->clock->advance('1 second');
        self::assertNotSame('', $project->signIn(self::NEW_PASSWORD));
    }

    public function testRemembersThatTheMailboxAloneChoseThePassword(): void
    {
        $project = new AuthProject();
        $project->signIn();

        self::reset($project, $project->receiveCode('/v1/password/forgot'), self::NEW_PASSWORD);

        self::assertSame([1], $project->column('SELECT is_password_by_email FROM mfa_enrollments'));
    }

    private static function reset(AuthProject $project, EmailedCode $code, string $password): int
    {
        return $project->post('/v1/password/reset', [...$code->fields(), 'newPassword' => $password])->status;
    }
}
