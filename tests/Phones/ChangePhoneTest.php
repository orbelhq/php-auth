<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class ChangePhoneTest extends TestCase
{
    /** A phone that receives nothing counts too. */
    public function testAcceptsTenRequestsOfAUserInADay(): void
    {
        $project = UserPhone::projectWithSms();
        $phone = new UserPhone($project);
        $token = $project->signIn();
        self::askWrongly($project, $token, 9);

        $last = [$phone->askFor('/v1/phone/change', $token), $phone->askFor('/v1/phone/change', $token)];

        self::assertSame([202, 429], array_column($last, 'status'));
        self::assertSame('too_many_requests', $last[1]->code);
    }

    public function testCountsEachUserAlone(): void
    {
        $project = UserPhone::projectWithSms();
        $project->post('/v1/users', ['email' => 'tom@example.com', 'password' => AuthProject::PASSWORD]);
        self::askWrongly($project, $project->signIn(), 10);

        $ofTom = new UserPhone($project)->askFor('/v1/phone/change', $project->signIn(email: 'tom@example.com'));

        self::assertSame(202, $ofTom->status);
    }

    public function testAcceptsMoreRequestsOnlyTheNextDay(): void
    {
        $project = UserPhone::projectWithSms();
        self::askWrongly($project, $project->signIn(), 10);
        $phone = new UserPhone($project);
        $project->clock->advance('1439 minutes');
        $before = $phone->askFor('/v1/phone/change', $project->signIn());
        $project->clock->advance('1 minute');
        $after = $phone->askFor('/v1/phone/change', $project->signIn());

        self::assertSame([429, 202], [$before->status, $after->status]);
    }

    private static function askWrongly(AuthProject $project, string $token, int $number): void
    {
        $wrong = new UserPhone($project, '+225');

        for ($request = 1; $request <= $number; $request++) {
            $wrong->askFor('/v1/phone/change', $token);
        }
    }
}
