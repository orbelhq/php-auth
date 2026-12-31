<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Otps;

use Members\Users\Domain\Errors\EmailAlreadyUsed;
use Orbel\Application\Json;
use Orbel\Security\UserProvider;
use Orbel\SignIn\AuthKeys;
use Orbel\SignIn\Otps\OtpCodes;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\ForgivingUsers;
use PHPUnit\Framework\TestCase;

final class SignInWithEmailOtpTest extends TestCase
{
    public function testOpensOneSessionThatSaysHow(): void
    {
        $project = new AuthProject();
        $code = $project->receiveCode('/v1/otps');

        $opened = $project->post('/v1/otp-sessions', $code->fields());
        $again = $project->post('/v1/otp-sessions', $code->fields());

        self::assertSame([201, 401, 'wrong_code'], [$opened->status, $again->status, $again->code]);
        self::assertSame(['email_otp'], $project->column('SELECT method FROM user_sessions'));
    }

    public function testKeepsTheNameOfTheDevice(): void
    {
        $project = new AuthProject();
        $code = $project->receiveCode('/v1/otps');

        $project->post('/v1/otp-sessions', [...$code->fields(), 'deviceName' => 'Phone of Ada']);

        self::assertSame(['Phone of Ada'], $project->column('SELECT device_name FROM user_sessions'));
    }

    public function testAcceptsTheFifthTry(): void
    {
        self::assertSame(201, self::statusAfterWrongCodes(4));
    }

    public function testRefusesTheSixthTry(): void
    {
        self::assertSame(401, self::statusAfterWrongCodes(5));
    }

    public function testRefusesACodeAfterTenMinutes(): void
    {
        $project = new AuthProject();
        $code = $project->receiveCode('/v1/otps');
        $project->clock->advance('10 minutes');

        self::assertSame(401, $project->post('/v1/otp-sessions', $code->fields())->status);
    }

    public function testKeepsTheFirstCodeWhenAnotherOneLeaves(): void
    {
        $project = new AuthProject();
        [$first, $second] = [$project->receiveCode('/v1/otps'), $project->receiveCode('/v1/otps')];

        self::assertSame(201, $project->post('/v1/otp-sessions', $second->fields())->status);
        self::assertSame(201, $project->post('/v1/otp-sessions', $first->fields())->status);
    }

    public function testRefusesAUserWhoCannotSignInAnyMore(): void
    {
        $users = new ForgivingUsers(new EmailAlreadyUsed());
        $project = new AuthProject(objects: [UserProvider::class => $users]);

        $refused = $project->post('/v1/otp-sessions', $project->receiveCode('/v1/otps')->fields());

        self::assertSame([409, 'email_already_used'], [$refused->status, $refused->code]);
        self::assertSame([], $project->column('SELECT method FROM user_sessions'));
    }

    public function testLetsTheUserInWhileSomebodyAttacksTheAccount(): void
    {
        $project = new AuthProject(['SIGN_INS_PER_IP' => '1000']);
        $project->post('/v1/otp-sessions', $project->receiveCode('/v1/otps')->fields());

        $project->attack();

        self::assertNotSame('', $project->signIn());
    }

    public function testWritesAWrongCodeInTheLogs(): void
    {
        $project = new AuthProject();

        $project->post('/v1/otp-sessions', $project->receiveCode('/v1/otps')->withWrongDigits()->fields());

        self::assertSame(1, $project->logs->count('authn_login_fail'));
    }

    public function testRefusesTheCodeOfAnUnknownEmail(): void
    {
        $project = new AuthProject();
        $asked = $project->post('/v1/otps', ['email' => 'nobody@example.com']);
        $id = Json::text($asked->body['id'] ?? '');
        $code = new OtpCodes(AuthKeys::of(AuthProject::KEY))->codeOf($id);

        self::assertSame('wrong_code', $project->post('/v1/otp-sessions', ['id' => $id, 'code' => $code])->code);
    }

    public function testRefusesTheCodeOfANewPassword(): void
    {
        $project = new AuthProject();
        $code = $project->receiveCode('/v1/password/forgot');

        self::assertSame(401, $project->post('/v1/otp-sessions', $code->fields())->status);
        $reset = $project->post('/v1/password/reset', [...$code->fields(), 'newPassword' => 'marble-lantern-77']);
        self::assertSame(204, $reset->status);
    }

    private static function statusAfterWrongCodes(int $tries): int
    {
        $project = new AuthProject();
        $code = $project->receiveCode('/v1/otps');
        $wrong = $code->withWrongDigits()->fields();

        foreach (range(1, $tries) as $try) {
            self::assertSame(401, $project->post('/v1/otp-sessions', $wrong)->status, "try {$try}");
        }

        return $project->post('/v1/otp-sessions', $code->fields())->status;
    }
}
