<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use LogicException;
use Orbel\Application\Json;
use Orbel\SignIn\Tests\Phones\UserPhone;
use Orbel\Testing\TestAnswer;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class CreatesAccountsTest extends TestCase
{
    private const string NEW_EMAIL = 'tom@example.com';

    public function testCreatesAnAccountWithTheFirstCodeOfAnEmail(): void
    {
        $project = UserPhone::projectWithNewAccounts();

        self::assertSame(201, self::signInByEmail($project)->status);
        self::assertSame(
            [AuthProject::EMAIL, self::NEW_EMAIL],
            $project->column('SELECT email FROM users ORDER BY email'),
        );
    }

    public function testCreatesAnAccountWithTheFirstCodeOfAPhone(): void
    {
        $project = UserPhone::projectWithNewAccounts();
        $phone = new UserPhone($project);

        self::assertSame(201, $phone->signIn($phone->receiveCode())->status);
        self::assertSame([UserPhone::IVORIAN], $project->column(
            'SELECT phone FROM user_phones JOIN users ON users.id = user_id WHERE email IS NULL',
        ));
    }

    public function testFindsTheAccountThatAnotherCodeCreated(): void
    {
        $project = UserPhone::projectWithNewAccounts();
        $phone = new UserPhone($project);
        [$first, $second] = [$phone->receiveCode(), $phone->receiveCode()];
        $phone->signIn($first);

        self::assertSame(201, $phone->signIn($second)->status);
        self::assertSame([1], $project->column('SELECT COUNT(DISTINCT user_id) FROM user_sessions'));
    }

    public function testEndsTheOtherCodesOfANewAccountWithItsNewPassword(): void
    {
        $project = UserPhone::projectWithNewAccounts();
        $other = $project->receiveCode('/v1/otps', self::NEW_EMAIL);
        $token = Json::text(self::signInByEmail($project)->body['token'] ?? '');

        $changed = $project->post('/v1/password/change', ['newPassword' => 'another-harbour-43'], $token);

        self::assertSame(204, $changed->status);
        $project->clock->advance('1 second');
        self::assertSame('wrong_code', $project->post('/v1/otp-sessions', $other->fields())->code);
    }

    public function testCreatesNothingWithAWrongCode(): void
    {
        $project = UserPhone::projectWithNewAccounts();
        $code = $project->receiveCode('/v1/otps', self::NEW_EMAIL);

        self::assertSame('wrong_code', $project->post('/v1/otp-sessions', $code->withWrongDigits()->fields())->code);
        self::assertSame([1], $project->column('SELECT COUNT(*) FROM users'));
    }

    public function testCreatesNoAccountForAForgottenPassword(): void
    {
        $project = UserPhone::projectWithNewAccounts();
        $project->post('/v1/password/forgot', ['email' => self::NEW_EMAIL]);

        self::assertSame('', $project->messages());
    }

    public function testAsksTheProjectForItsUserCreator(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('UserCreator');

        new AuthProject(folder: WitnessFolder::of('faults/no-user-creator'));
    }

    private static function signInByEmail(AuthProject $project): TestAnswer
    {
        $code = $project->receiveCode('/v1/otps', self::NEW_EMAIL);

        return $project->post('/v1/otp-sessions', $code->fields());
    }
}
