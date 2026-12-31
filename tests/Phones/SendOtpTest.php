<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class SendOtpTest extends TestCase
{
    public function testStillSendsACodeByEmail(): void
    {
        $project = UserPhone::projectWithSms();
        $code = $project->receiveCode('/v1/otps');

        self::assertSame(201, $project->post('/v1/otp-sessions', $code->fields())->status);
        self::assertSame(['email_otp'], $project->column('SELECT method FROM user_sessions'));
    }

    /** @param array<string, string> $fields */
    #[TestWith([[]], 'nothing')]
    #[TestWith([['email' => AuthProject::EMAIL, 'phone' => UserPhone::IVORIAN]], 'both')]
    public function testAsksForAnEmailOrAPhone(array $fields): void
    {
        $project = UserPhone::projectWithSms();

        $refused = $project->post('/v1/otps', $fields + ['phone' => '']);

        self::assertSame(422, $refused->status);
        self::assertSame(2, substr_count(Json::text($refused->body), '"code":"exactly_one_required"'));
    }
}
