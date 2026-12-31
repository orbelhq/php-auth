<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Authenticators;

use Orbel\Application\Json;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\UsersWithoutEmail;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class AddAuthenticatorTest extends TestCase
{
    public function testShowsWhatTheApplicationNeedsOnce(): void
    {
        $added = UserApp::addedTo(new AuthProject(folder: WitnessFolder::of('mfa')));

        self::assertSame(201, $added->added->status);
        self::assertSame(['id', 'secret', 'uri', 'recoveryCodes'], array_keys($added->added->body));
        self::assertSame(
            "otpauth://totp/Dinners:ada%40example.com?secret={$added->secret}&issuer=Dinners",
            $added->added->body['uri'] ?? '',
        );
        self::assertCount(10, array_unique($added->recoveryCodes()));
        self::assertMatchesRegularExpression('/\A[0-9a-f]{4}(-[0-9a-f]{4}){3}\z/', $added->recoveryCode());
    }

    public function testNamesTheAccountOfAUserWithoutAnEmail(): void
    {
        $users = [UserProvider::class => new UsersWithoutEmail()];
        $project = new AuthProject(folder: WitnessFolder::of('mfa'), objects: $users);

        $uri = UserApp::addedTo($project)->added->body['uri'] ?? '';

        self::assertIsString($uri);
        $user = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        self::assertStringContainsString("Dinners:{$user}?", $uri);
    }

    public function testReplacesAnApplicationThatNeverServed(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $lost = UserApp::addedTo($project);
        $kept = UserApp::addedTo($project);

        self::assertSame('wrong_code', $lost->signIn($lost->code())->code);
        self::assertSame(201, $kept->signIn($kept->code())->status);
        self::assertSame([10], $project->column('SELECT COUNT(*) FROM recovery_codes'));
    }

    public function testNeverReplacesTheApplicationInPlace(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $app = UserApp::addedTo($project);
        $app->openSession();

        $refused = UserApp::addedTo($project)->added;

        self::assertSame([409, 'authenticator_exists'], [$refused->status, $refused->code]);
        self::assertSame(201, $app->signIn($app->recoveryCode())->status);
    }

    public function testRefusesASignInThatIsOver(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));

        self::assertSame('sign_in_expired', $project->post('/v1/authenticators', ['mfaToken' => 'one'])->code);
    }
}
