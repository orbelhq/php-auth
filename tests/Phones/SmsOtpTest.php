<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use LogicException;
use Orbel\SignIn\Phones\SmsOtp;
use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class SmsOtpTest extends TestCase
{
    public function testSendsAThousandSmsPerDayWithoutAWord(): void
    {
        self::assertEquals(new SmsOtp(['CI'])->perDay(1_000), new SmsOtp(['CI']));
    }

    public function testRefusesADayWithoutAnySms(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('perDay(0)');

        new SmsOtp(['CI'])->perDay(0);
    }

    public function testAcceptsNoEmailWhenItIsTheOnlyLine(): void
    {
        $project = UserPhone::projectWithSms("Orbel\SignIn\SignInMethod::smsOtp('CI');");
        $phone = UserPhone::addedTo($project);

        self::assertSame(422, $project->post('/v1/otps', ['email' => AuthProject::EMAIL])->status);
        self::assertSame(201, $phone->signIn($phone->receiveCode())->status);
    }
}
