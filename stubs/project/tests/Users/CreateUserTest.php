<?php

declare(strict_types=1);

namespace App\Tests\Users;

use App\Users\Application\CreateUser;
use App\Users\Domain\Errors\EmailTaken;
use Orbel\Testing\TestProject;
use PHPUnit\Framework\TestCase;

final class CreateUserTest extends TestCase
{
    public function testGivesAPasswordThatOnlyServesToChooseAnotherOne(): void
    {
        $api = new TestProject();
        $ada = Ada::createdIn($api);

        $refused = $ada->signIn($ada->temporaryPassword);
        $opened = $ada->signIn($ada->temporaryPassword, ['newPassword' => Ada::PASSWORD]);

        self::assertSame([409, 'password_change_required'], [$refused->status, $refused->code]);
        self::assertSame(201, $opened->status);
        Ada::leaveThisMoment($api);
        self::assertSame(201, $ada->signIn(Ada::PASSWORD)->status);
        self::assertSame(401, $ada->signIn($ada->temporaryPassword)->status);
    }

    public function testRefusesTheTemporaryPasswordAsTheNewOne(): void
    {
        $ada = Ada::createdIn(new TestProject());

        $answer = $ada->signIn($ada->temporaryPassword, ['newPassword' => $ada->temporaryPassword]);

        self::assertSame([409, 'password_change_required'], [$answer->status, $answer->code]);
    }

    public function testGivesAPasswordForSevenDays(): void
    {
        $api = new TestProject();
        $ada = Ada::createdIn($api);

        foreach (['6 days', '23 hours', '59 minutes', '59 seconds'] as $duration) {
            $api->advanceClock($duration);
        }

        self::assertSame('password_change_required', $ada->signIn($ada->temporaryPassword)->code);

        $api->advanceClock('1 second');
        $answer = $ada->signIn($ada->temporaryPassword, ['newPassword' => Ada::PASSWORD]);

        self::assertSame([409, 'temporary_password_expired'], [$answer->status, $answer->code]);
    }

    public function testRefusesAnEmailThatAnotherUserHas(): void
    {
        $api = new TestProject();
        Ada::createdIn($api);

        $this->expectException(EmailTaken::class);

        $api->run(CreateUser::class, email: 'Ada@Example.com');
    }
}
