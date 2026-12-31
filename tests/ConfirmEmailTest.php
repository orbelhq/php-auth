<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use PHPUnit\Framework\TestCase;

final class ConfirmEmailTest extends TestCase
{
    private const string NEW_EMAIL = 'ada@example.org';

    public function testChangesTheEmailOnceItsCodeComesBack(): void
    {
        $project = new AuthProject();
        $token = $project->signIn();
        $code = $project->receiveCode('/v1/email/change', self::NEW_EMAIL, $token);
        self::assertSame('', $project->signIn(email: self::NEW_EMAIL));

        self::assertSame(204, $project->post('/v1/email/confirm', $code->fields(), $token)->status);

        self::assertSame('unauthenticated', $project->post('/v1/email/confirm', $code->fields(), $token)->code);
        $project->clock->advance('1 second');
        self::assertSame('', $project->signIn());
        self::assertNotSame('', $project->signIn(email: self::NEW_EMAIL));
    }

    public function testLetsTheUserInWhileSomebodyAttacksTheNewEmail(): void
    {
        $project = new AuthProject(['SIGN_INS_PER_IP' => '1000']);
        $token = $project->signIn();
        $code = $project->receiveCode('/v1/email/change', self::NEW_EMAIL, $token);
        $project->post('/v1/email/confirm', $code->fields(), $token);
        $project->clock->advance('1 second');

        $project->attack(self::NEW_EMAIL);

        self::assertNotSame('', $project->signIn(email: self::NEW_EMAIL));
    }

    public function testTellsTheOldEmailWithoutACode(): void
    {
        $project = new AuthProject();
        $token = $project->signIn();
        $code = $project->receiveCode('/v1/email/change', self::NEW_EMAIL, $token);
        $project->post('/v1/email/confirm', $code->fields(), $token);

        $told = $project->messages();

        self::assertStringStartsWith("to: ada@example.com\nsubject: Your email for Dinners was changed\n", $told);
        self::assertDoesNotMatchRegularExpression('/\d{8}/', $told);
    }

    public function testRefusesTheEmailOfAnotherAndKeepsTheCode(): void
    {
        $project = new AuthProject();
        $project->post('/v1/users', ['email' => self::NEW_EMAIL]);
        $token = $project->signIn();
        $code = $project->receiveCode('/v1/email/change', self::NEW_EMAIL, $token);

        $first = $project->post('/v1/email/confirm', $code->fields(), $token);
        $second = $project->post('/v1/email/confirm', $code->fields(), $token);

        self::assertSame([409, 'email_taken'], [$first->status, $first->code]);
        self::assertSame('email_taken', $second->code);
    }

    public function testRefusesTheCodeOfSomebodyElse(): void
    {
        $project = new AuthProject();
        $token = $project->signIn();
        $code = $project->receiveCode('/v1/email/change', self::NEW_EMAIL, $token);
        $project->post('/v1/users', ['email' => 'tom@example.com', 'password' => AuthProject::PASSWORD]);

        $stranger = $project->post('/v1/email/confirm', $code->fields(), $project->signIn(email: 'tom@example.com'));

        self::assertSame([401, 'wrong_code'], [$stranger->status, $stranger->code]);
        self::assertSame(204, $project->post('/v1/email/confirm', $code->fields(), $token)->status);
    }
}
