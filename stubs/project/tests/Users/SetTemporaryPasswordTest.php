<?php

declare(strict_types=1);

namespace App\Tests\Users;

use App\Users\Application\SetTemporaryPassword;
use Orbel\Testing\TestProject;
use PHPUnit\Framework\TestCase;

final class SetTemporaryPasswordTest extends TestCase
{
    public function testReplacesThePasswordAndEndsEachSession(): void
    {
        $api = new TestProject();
        $ada = Ada::withPasswordIn($api);

        $temporary = Ada::shown($api->run(SetTemporaryPassword::class, userId: $ada->id->value))->temporaryPassword;

        self::assertSame(0, $ada->openSessions());
        self::assertSame('wrong_credentials', $ada->signIn(Ada::PASSWORD)->code);
        self::assertSame('password_change_required', $ada->signIn($temporary)->code);
    }
}
