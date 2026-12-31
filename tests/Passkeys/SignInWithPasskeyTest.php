<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use Closure;
use Members\Users\Domain\Errors\EmailAlreadyUsed;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Tests\Authenticators\UserApp;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\ForgivingUsers;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class SignInWithPasskeyTest extends TestCase
{
    public function testOpensASessionThatSaysHow(): void
    {
        $project = UserPasskey::project();

        $answer = UserPasskey::addedTo($project, $project->signIn())->signIn();

        self::assertSame(201, $answer->status);
        self::assertContains('passkey', $project->column('SELECT method FROM user_sessions'));
    }

    #[DataProviderExternal(WrongCeremony::class, 'all')]
    public function testRefusesWhatNoHonestDeviceSigns(WrongCeremony $wrong): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());

        $refused = $passkey->signIn($wrong->change(...));

        self::assertSame([401, 'wrong_passkey'], [$refused->status, $refused->code]);
    }

    public function testRefusesAPasskeyThatNobodyAdded(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());
        $forged = $passkey->on(new Device($passkey->device->id));
        $unknown = $passkey->on(new Device());

        self::assertSame(['wrong_passkey', 'wrong_passkey'], [$forged->signIn()->code, $unknown->signIn()->code]);
    }

    public function testRefusesAPasskeyThatNamesAnotherUser(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());
        $passkey->device->userHandle = 'dG9t';

        self::assertSame('wrong_passkey', $passkey->signIn()->code);
    }

    public function testRefusesANewPasskeyInPlaceOfASignature(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());

        $refused = $project->post('/v1/passkey-sessions', [
            'id' => $passkey->askToSignIn()->body['id'] ?? '',
            'credential' => $passkey->device->create(new Ceremony('webauthn.get', 'AAAA', UserPasskey::DOMAIN)),
        ]);

        self::assertSame('wrong_passkey', $refused->code);
    }

    public function testRefusesACredentialThatIsNoCredential(): void
    {
        $project = UserPasskey::project();
        $asked = $project->post('/v1/passkey-challenges')->body['id'] ?? '';

        $refused = $project->post('/v1/passkey-sessions', ['id' => $asked, 'credential' => '{"id": 7}']);

        self::assertSame('wrong_passkey', $refused->code);
    }

    public function testTakesTheAnswerToARequestOnce(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());
        $asked = $passkey->askToSignIn();
        $passkey->on(new Device())->answer($asked);

        self::assertSame('wrong_passkey', $passkey->answer($asked)->code);
    }

    public function testAcceptsASignatureDuringFiveMinutes(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());
        [$inTime, $tooLate] = [$passkey->askToSignIn(), $passkey->askToSignIn()];

        $project->clock->advance('299 seconds');
        self::assertSame(201, $passkey->answer($inTime)->status);
        $project->clock->advance('1 second');
        self::assertSame('wrong_passkey', $passkey->answer($tooLate)->code);
    }

    public function testNeverSignsInWithTheRequestOfANewPasskey(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());

        $refused = $passkey->answer($passkey->askToAdd(), UserPasskey::signRightly(...));

        self::assertSame('wrong_passkey', $refused->code);
    }

    public function testAcceptsAPasskeyThatSeveralDevicesShare(): void
    {
        $project = UserPasskey::project();
        $isShared = static fn(Ceremony $ceremony): int => $ceremony->flags |= Ceremony::SHARED;
        $passkey = UserPasskey::of($project, $project->signIn());
        $passkey->add($isShared);

        self::assertSame(201, $passkey->signIn($isShared)->status);
    }

    /** Its owner copied it, or somebody else did. */
    public function testRefusesACounterThatGoesBack(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());
        $counted = static fn(int $counter): Closure
            => static fn(Ceremony $ceremony): int => $ceremony->counter = $counter;

        self::assertSame(201, $passkey->signIn($counted(7))->status);
        self::assertSame('wrong_passkey', $passkey->signIn($counted(7))->code);
        self::assertSame(201, $passkey->signIn($counted(8))->status);
    }

    public function testRefusesAUserWhoCannotSignInAnyMore(): void
    {
        $users = [UserProvider::class => new ForgivingUsers(new EmailAlreadyUsed())];
        $project = new AuthProject(UserPasskey::SETTINGS, WitnessFolder::of('passkeys'), $users);
        $passkey = UserPasskey::addedTo($project, $project->signIn());

        self::assertSame('email_already_used', $passkey->signIn()->code);
    }

    public function testSaysInTheLogsWhichCheckFailed(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());

        $passkey->signIn(static fn(Ceremony $ceremony): int => $ceremony->flags = Ceremony::PRESENT);

        self::assertSame(1, $project->logs->count('authn_login_fail'));
        self::assertStringContainsString(
            '"error.type":"Webauthn\\\\Exception\\\\AuthenticatorResponseVerificationException"',
            $project->logs->text(),
        );
    }

    public function testSaysInTheLogsThatNobodyKnowsTheRequest(): void
    {
        $project = UserPasskey::project();

        $project->post('/v1/passkey-sessions', ['id' => 'unknown', 'credential' => '{}']);

        self::assertStringContainsString('PasskeyRefused', $project->logs->text());
    }

    public function testAsksTheSecondProofAfterAnyPasskeyWithoutAnExemption(): void
    {
        $folder = WitnessFolder::of('passkeys');
        $project = new AuthProject(UserPasskey::SETTINGS, $folder);
        $old = UserPasskey::addedTo($project, $project->signIn());
        WitnessFolder::change($folder, 'passkeys-with-mfa');
        $file = "{$folder}/src/Users/EntryPoints/SignInMethods.php";
        $exemption = '->exceptAfter(SignInWithPasskey::class)';
        file_put_contents($file, str_replace($exemption, '', (string) file_get_contents($file)));
        $withMfa = new AuthProject(UserPasskey::SETTINGS + ['DATABASE_URL' => $project->database], $folder);
        $token = UserApp::addedTo($withMfa)->openSession();

        $answer = $old->to($withMfa, $token)->signIn();

        self::assertSame([202, 'totp'], [$answer->status, $answer->body['step'] ?? '']);
    }

    public function testAcceptsTheAndroidApplicationOfTheProject(): void
    {
        $bytes = str_repeat("\xAB", 32);
        $certificate = ['PASSKEY_ANDROID_CERTIFICATES' => implode(':', str_split(bin2hex($bytes), 2))];
        $project = UserPasskey::project(UserPasskey::SETTINGS + $certificate);
        $name = 'android:apk-key-hash:' . rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
        $isAndroid = static fn(Ceremony $ceremony): string => $ceremony->origin = $name;
        $passkey = UserPasskey::of($project, $project->signIn());

        $passkey->add($isAndroid);

        self::assertSame(201, $passkey->signIn($isAndroid)->status);
    }

    public function testReplacesTheSecondProofForAPasskeyAddedWithIt(): void
    {
        $folder = WitnessFolder::of('passkeys');
        $project = new AuthProject(UserPasskey::SETTINGS, $folder);
        $old = UserPasskey::addedTo($project, $project->signIn());
        WitnessFolder::change($folder, 'passkeys-with-mfa');
        $withMfa = new AuthProject(UserPasskey::SETTINGS + ['DATABASE_URL' => $project->database], $folder);
        $token = UserApp::addedTo($withMfa)->openSession();
        $asked = UserPasskey::of($withMfa, $token)->askToAdd();

        $new = UserPasskey::addedTo($withMfa, $token);

        self::assertSame([], UserPasskey::options($asked)['excludeCredentials'] ?? null);
        self::assertSame(201, $new->signIn()->status);
        self::assertSame('wrong_passkey', $old->to($withMfa, $token)->signIn()->code);
    }
}
