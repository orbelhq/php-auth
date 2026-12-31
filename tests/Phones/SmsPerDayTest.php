<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

/** The project writes `->perDay(12)`. */
#[RunTestsInSeparateProcesses]
final class SmsPerDayTest extends TestCase
{
    public function testSendsNoMoreCodesThanTheProjectAllows(): void
    {
        $project = UserPhone::projectWithSms();
        $token = $project->signIn();

        $last = self::askForNewPhones($project, $token, 12);
        $refused = self::askForNewPhones($project, $token, 1);

        self::assertSame([202, 429], [$last, $refused]);
        self::assertSame(1, $project->logs->count('excess_rate_limit_exceeded'));
    }

    public function testCountsOnlyTheSmsThatLeave(): void
    {
        $project = UserPhone::projectWithSms();
        new UserPhone($project)->askFor();

        self::assertSame(202, self::askForNewPhones($project, $project->signIn(), 12));
    }

    public function testRefusesAnUnknownPhoneAlikeOnceTheDayIsOver(): void
    {
        $project = UserPhone::projectWithSms();
        self::askForNewPhones($project, $project->signIn(), 12);

        self::assertSame(429, new UserPhone($project)->askFor()->status);
    }

    public function testBeginsAgainAfterADay(): void
    {
        $project = UserPhone::projectWithSms();
        self::askForNewPhones($project, $project->signIn(), 12);
        $project->clock->advance('24 hours');

        self::assertSame(202, self::askForNewPhones($project, $project->signIn(), 1));
    }

    /** @return int the last status */
    private static function askForNewPhones(AuthProject $project, string $token, int $number): int
    {
        $status = 0;

        for ($phone = 1; $phone <= $number; $phone++) {
            $wanted = new UserPhone($project, sprintf('+141655501%02d', $phone));
            $status = $wanted->askFor('/v1/phone/change', $token)->status;
        }

        return $status;
    }
}
