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

        $statuses = self::askForNewPhones($project, 13);

        self::assertSame([...array_fill(0, 12, 202), 429], $statuses);
        self::assertSame(1, $project->logs->count('excess_rate_limit_exceeded'));
    }

    public function testCountsOnlyTheSmsThatLeave(): void
    {
        $project = UserPhone::projectWithSms();
        new UserPhone($project)->askFor();

        self::assertNotContains(429, self::askForNewPhones($project, 12));
    }

    public function testRefusesAnUnknownPhoneAlikeOnceTheDayIsOver(): void
    {
        $project = UserPhone::projectWithSms();
        self::askForNewPhones($project, 12);

        self::assertSame(429, new UserPhone($project)->askFor()->status);
    }

    public function testBeginsAgainAfterADay(): void
    {
        $project = UserPhone::projectWithSms();
        self::askForNewPhones($project, 12);
        $project->clock->advance('24 hours');

        self::assertSame([202], self::askForNewPhones($project, 1));
    }

    /**
     * Ada asks for the first ones, then Tom: one user cannot ask for all of them.
     *
     * @return list<int> the statuses
     */
    private static function askForNewPhones(AuthProject $project, int $number): array
    {
        $project->post('/v1/users', ['email' => 'tom@example.com', 'password' => AuthProject::PASSWORD]);
        $tokens = [$project->signIn(), $project->signIn(email: 'tom@example.com')];

        return array_map(static function (int $phone) use ($project, $tokens): int {
            $wanted = new UserPhone($project, sprintf('+141655501%02d', $phone));

            return $wanted->askFor('/v1/phone/change', $tokens[$phone > 10 ? 1 : 0])->status;
        }, range(1, $number));
    }
}
