<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class SendSmsOtpTest extends TestCase
{
    private const string NEW_PLACE = '192.0.2.9';

    public function testOpensASessionThatSaysHow(): void
    {
        $project = UserPhone::projectWithSms();
        $phone = UserPhone::addedTo($project);

        self::assertSame(201, $phone->signIn($phone->receiveCode())->status);
        self::assertSame(['sms_otp'], $project->column('SELECT method FROM user_sessions'));
    }

    public function testAcceptsACodeOnce(): void
    {
        $phone = UserPhone::addedTo(UserPhone::projectWithSms());
        $code = $phone->receiveCode();
        $phone->signIn($code);

        self::assertSame('wrong_code', $phone->signIn($code)->code);
    }

    public function testRefusesAWrongCode(): void
    {
        $phone = UserPhone::addedTo(UserPhone::projectWithSms());

        self::assertSame('wrong_code', $phone->signIn($phone->receiveCode()->withWrongDigits())->code);
    }

    public function testSaysWhatTheCodeIsFor(): void
    {
        $project = UserPhone::projectWithSms();
        UserPhone::addedTo($project)->askFor();

        $message = $project->messages();

        self::assertStringContainsString('Your code for Dinners is', $message);
        self::assertStringContainsString('10 minutes', $message);
    }

    public function testSendsNothingToAPhoneThatNobodyHas(): void
    {
        $project = UserPhone::projectWithSms();
        $asked = new UserPhone($project)->askFor();

        self::assertSame([202, ['id', 'expiresAt']], [$asked->status, array_keys($asked->body)]);
        self::assertStringNotContainsString('Your code', $project->messages());
    }

    public function testDoesTheSameWorkForAPhoneThatNobodyHas(): void
    {
        $project = UserPhone::projectWithSms();
        $known = UserPhone::addedTo($project);
        $unknown = new UserPhone($project, UserPhone::CANADIAN);
        $known->askFor();
        $unknown->askFor();

        self::assertSame(
            $project->statementsOf(static fn() => $known->askFor()),
            $project->statementsOf(static fn() => $unknown->askFor()),
        );
    }

    /** The limit of the account stays, because only a code received by email proves the place (J5). */
    public function testLeavesAnAttackedAccountProtected(): void
    {
        $project = UserPhone::projectWithSms();
        $phone = UserPhone::addedTo($project);
        $code = $phone->receiveCode();
        $project->attack();
        $project->postFrom(self::NEW_PLACE, '/v1/otp-sessions', $code->fields());

        $ada = ['email' => AuthProject::EMAIL, 'password' => AuthProject::PASSWORD];

        self::assertSame(429, $project->postFrom(self::NEW_PLACE, '/v1/sessions', $ada)->status);
    }

    public function testCountsAPhoneOnceHoweverItIsWritten(): void
    {
        $project = UserPhone::projectWithSms();
        $written = ['+2250123456789', '+225 01 23 45 67 89', '+225-0123-456789'];

        foreach (range(1, 10) as $time) {
            new UserPhone($project, $written[$time % 3])->askFor();
        }

        self::assertSame(429, new UserPhone($project, '+225 (01) 23456789')->askFor()->status);
    }

    public function testNoLongerSendsACodeThatIsOver(): void
    {
        $project = UserPhone::projectWithSms();
        UserPhone::addedTo($project)->askFor();
        $project->clock->advance('11 minutes');

        self::assertStringNotContainsString('Your code', $project->messages());
    }

    public function testKeepsNeitherThePhoneNorTheCodeInTheEvent(): void
    {
        $project = UserPhone::projectWithSms();
        $project->post('/v1/phone/change', ['phone' => UserPhone::IVORIAN], $project->signIn());

        $jobs = implode(' ', array_map(strval(...), array_filter(
            $project->column('SELECT payload FROM background_jobs'),
            is_string(...),
        )));

        self::assertStringContainsString('otpId', $jobs);
        self::assertStringNotContainsString('0123456789', $jobs);
    }
}
