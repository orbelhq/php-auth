<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Authenticators;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class AuthenticatorsTest extends TestCase
{
    public function testOpensASessionWithThePasswordThenTheCode(): void
    {
        $project = self::project();
        $app = UserApp::addedTo($project);

        self::assertSame(201, $app->signIn($app->code())->status);
        self::assertSame(['password+mfa'], $project->column('SELECT method FROM user_sessions'));
    }

    public function testAcceptsACodeOnce(): void
    {
        $app = UserApp::addedTo(self::project());
        $code = $app->code();
        $app->signIn($code);

        self::assertSame([401, 'wrong_code'], [$app->signIn($code)->status, $app->signIn($code)->code]);
        self::assertSame(201, $app->signIn($app->code(steps: 1))->status);
    }

    public function testRefusesACodeFromBeforeTheLastOne(): void
    {
        $app = UserApp::addedTo(self::project());
        $app->signIn($app->code());

        self::assertSame('wrong_code', $app->signIn($app->code(steps: -1))->code);
    }

    public function testAcceptsTheSpaceThatTheApplicationShows(): void
    {
        $app = UserApp::addedTo(self::project());

        self::assertSame(201, $app->signIn(implode(' ', str_split($app->code(), 3)))->status);
    }

    #[TestWith([true], 'as it was shown')]
    #[TestWith([false], 'in capitals, without its hyphens')]
    public function testAcceptsARecoveryCodeOnce(bool $isAsShown): void
    {
        $app = UserApp::addedTo(self::project());
        $app->openSession();
        $shown = $app->recoveryCode();
        $code = $isAsShown ? $shown : strtoupper(str_replace('-', '', $shown));

        self::assertSame(201, $app->signIn($code)->status);
        self::assertSame('wrong_code', $app->signIn($shown)->code);
        self::assertSame(201, $app->signIn($app->recoveryCode(1))->status);
    }

    public function testRefusesARecoveryCodeBeforeTheApplicationServed(): void
    {
        $app = UserApp::addedTo(self::project());

        self::assertSame('wrong_code', $app->signIn($app->recoveryCode())->code);
    }

    /** Somebody who closed the page before noting the secret can begin again. */
    public function testStillAsksForAnApplicationUntilOneServed(): void
    {
        $project = self::project();
        UserApp::addedTo($project);
        $fields = ['email' => AuthProject::EMAIL, 'password' => AuthProject::PASSWORD];

        self::assertSame('totp_enrollment', $project->post('/v1/sessions', $fields)->body['step'] ?? '');
    }

    public function testRefusesACodeOfAUserWithoutAnApplication(): void
    {
        $project = self::project();

        $answer = $project->post('/v1/mfa-sessions', ['mfaToken' => UserApp::firstProof($project), 'code' => '000000']);

        self::assertSame('wrong_code', $answer->code);
    }

    public function testKeepsNoSecretThatAnybodyCanRead(): void
    {
        $project = self::project();
        $app = UserApp::addedTo($project);

        $kept = $project->column('SELECT secret FROM authenticators UNION SELECT code_hash FROM recovery_codes');

        self::assertCount(11, $kept);
        $read = static fn(mixed $one): string => base64_decode(Json::text($one), true) . Json::text($one);
        $readable = array_map($read, $kept);
        $secrets = [$app->secret, $app->key(), ...$app->recoveryCodes()];
        self::assertSame(implode('', $readable), str_replace($secrets, '', implode('', $readable)));
        self::assertSame($project->logs->text(), str_replace($secrets, '', $project->logs->text()));
    }

    /** A new password does not let a thief of the mailbox go around the application. */
    public function testStillAsksTheApplicationAfterANewPassword(): void
    {
        $project = self::project();
        $token = UserApp::addedTo($project)->openSession();
        $project->clock->advance('1 second');
        $project->post('/v1/password/change', ['newPassword' => 'marble-lantern-77'], $token);
        $project->clock->advance('1 second');

        $fields = ['email' => AuthProject::EMAIL, 'password' => 'marble-lantern-77'];

        self::assertSame('totp', $project->post('/v1/sessions', $fields)->body['step'] ?? '');
    }

    private static function project(): AuthProject
    {
        return new AuthProject(folder: WitnessFolder::of('mfa'));
    }
}
