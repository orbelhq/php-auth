<?php

declare(strict_types=1);

namespace App\Tests\Users;

use Orbel\Testing\TestProject;
use PHPUnit\Framework\TestCase;

final class AccountTest extends TestCase
{
    private const string NEW_PASSWORD = 'marble-lantern-77';

    public function testChangesThePassword(): void
    {
        $api = new TestProject();
        $ada = Ada::withPasswordIn($api);

        $changed = $api->as($ada->id->value)->post('/v1/password/change', ['newPassword' => self::NEW_PASSWORD]);

        self::assertSame(204, $changed->status);
        self::assertSame(401, $ada->signIn(Ada::PASSWORD)->status);
        Ada::leaveThisMoment($api);
        self::assertSame(201, $ada->signIn(self::NEW_PASSWORD)->status);
    }

    public function testReplacesAForgottenPasswordWithTheCodeOfAnEmail(): void
    {
        $api = new TestProject();
        $ada = Ada::createdIn($api);
        $id = $api->post('/v1/password/forgot', ['email' => Ada::EMAIL])->body['id'] ?? '';

        $reset = $api->post('/v1/password/reset', [
            'id' => $id,
            'code' => self::codeSentBy($api),
            'newPassword' => self::NEW_PASSWORD,
        ]);

        self::assertSame(204, $reset->status);
        Ada::leaveThisMoment($api);
        self::assertSame(201, $ada->signIn(self::NEW_PASSWORD)->status);
    }

    public function testChangesTheEmailOnceItIsProved(): void
    {
        $api = new TestProject();
        $ada = Ada::withPasswordIn($api);
        $user = $api->as($ada->id->value);
        $id = $user->post('/v1/email/change', ['email' => 'ada@example.org'])->body['id'] ?? '';

        $confirmed = $user->post('/v1/email/confirm', ['id' => $id, 'code' => self::codeSentBy($api)]);

        self::assertSame(204, $confirmed->status);
        Ada::leaveThisMoment($api);
        $opened = $api->post('/v1/sessions', ['email' => 'ada@example.org', 'password' => Ada::PASSWORD]);
        self::assertSame(201, $opened->status);
    }

    /** On the machine of a developer, an email is only shown. */
    private static function codeSentBy(TestProject $api): string
    {
        ob_start();
        $api->runJobs();
        preg_match('/\b\d{8}\b/', (string) ob_get_clean(), $found);

        return $found[0] ?? '';
    }
}
