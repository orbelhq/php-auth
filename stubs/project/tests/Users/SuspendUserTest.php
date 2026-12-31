<?php

declare(strict_types=1);

namespace App\Tests\Users;

use App\Users\Application\ResumeUser;
use App\Users\Application\SuspendUser;
use Orbel\Testing\TestProject;
use PHPUnit\Framework\TestCase;

final class SuspendUserTest extends TestCase
{
    public function testEndsEachSessionOfTheUser(): void
    {
        $api = new TestProject();
        $ada = Ada::withPasswordIn($api);
        self::assertSame(1, $ada->openSessions());

        $api->run(SuspendUser::class, userId: $ada->id->value);

        self::assertSame(0, $ada->openSessions());
    }

    public function testRefusesASignInThatWasUnderwayDuringTheSuspension(): void
    {
        $api = new TestProject();
        $ada = Ada::withPasswordIn($api);
        $api->run(SuspendUser::class, userId: $ada->id->value);
        $api->run(ResumeUser::class, userId: $ada->id->value);

        $underway = $ada->signIn(Ada::PASSWORD);

        self::assertSame([401, 'wrong_credentials'], [$underway->status, $underway->code]);
        self::assertSame(0, $ada->openSessions());
    }

    public function testLetsAResumedUserSignInAgain(): void
    {
        $api = new TestProject();
        $ada = Ada::withPasswordIn($api);
        $api->run(SuspendUser::class, userId: $ada->id->value);

        $api->run(ResumeUser::class, userId: $ada->id->value);
        Ada::leaveThisMoment($api);

        self::assertSame(201, $ada->signIn(Ada::PASSWORD)->status);
    }
}
