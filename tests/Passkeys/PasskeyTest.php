<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use LogicException;
use Orbel\Persistence\OldRows;
use Orbel\SignIn\Passkeys\Passkey;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class PasskeyTest extends TestCase
{
    #[TestWith(['/v1/password/change', ''], 'when the user changes it')]
    #[TestWith(['/v1/password/reset', '/v1/password/forgot'], 'when the user forgot it')]
    public function testEndsWithThePassword(string $address, string $sender): void
    {
        $project = UserPasskey::project();
        $token = $project->signIn();
        $passkey = UserPasskey::addedTo($project, $token);
        $proof = $sender === '' ? [] : $project->receiveCode($sender)->fields();

        $changed = $project->post($address, $proof + ['newPassword' => 'another-harbour-43'], $token);

        self::assertSame(204, $changed->status);
        $project->clock->advance('1 second');
        self::assertSame('wrong_passkey', $passkey->signIn()->code);
    }

    /** A project changes a temporary password in this way (J39). */
    public function testEndsWithANewPasswordGivenAtTheSignIn(): void
    {
        $folder = WitnessFolder::of('passkeys');
        $file = "{$folder}/src/Users/Application/SignIn.php";
        $code = (string) file_get_contents($file);
        $newPassword = "\$input->deviceName, Password::hash('another-harbour-43')";
        file_put_contents($file, str_replace('$input->deviceName', $newPassword, $code));
        $project = new AuthProject(UserPasskey::SETTINGS, $folder);
        $token = $project->signIn();
        $project->clock->advance('1 second');
        $passkey = UserPasskey::addedTo($project, $token);
        self::assertCount(1, $project->column('SELECT id FROM passkeys'));

        $project->clock->advance('1 second');
        $project->signIn('another-harbour-43');

        $project->clock->advance('1 second');
        self::assertSame('wrong_passkey', $passkey->signIn()->code);
    }

    public function testStaysAfterANewEmail(): void
    {
        $project = UserPasskey::project();
        $token = $project->signIn();
        $passkey = UserPasskey::addedTo($project, $token);
        $passkey->askToAdd();
        $code = $project->receiveCode('/v1/email/change', 'ada@example.org', $token);

        $changed = $project->post('/v1/email/confirm', $code->fields(), $token);

        self::assertSame(204, $changed->status);
        self::assertSame([], $project->column('SELECT id FROM passkey_challenges'));
        $project->clock->advance('1 second');
        self::assertSame(201, $passkey->signIn()->status);
    }

    public function testStartsWithTheSignInOfTheProject(): void
    {
        $folder = WitnessFolder::of('passkeys');
        WitnessFolder::change($folder, 'passkeys-as-only-line');
        $project = new AuthProject(UserPasskey::SETTINGS, $folder);

        self::assertSame(201, UserPasskey::addedTo($project, $project->signIn())->signIn()->status);
    }

    #[TestWith([], 'alone')]
    #[TestWith(['faults/passkey-and-pin'], 'with a PIN, which is added in the same way')]
    public function testRefusesAProjectWhereNobodyCanSignInAFirstTime(string $fault = 'faults/passkey-alone'): void
    {
        $folder = WitnessFolder::of('passkeys');
        WitnessFolder::change($folder, 'passkeys-as-only-line');
        WitnessFolder::change($folder, 'faults/passkey-alone');
        WitnessFolder::change($folder, $fault);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SignInMethod::passkey()');

        new AuthProject(UserPasskey::SETTINGS, $folder);
    }

    public function testCountsNoSecondProofAsAFirstOne(): void
    {
        $folder = WitnessFolder::of('passkeys-as-only-line');
        WitnessFolder::change($folder, 'faults/passkey-alone');
        file_put_contents(
            "{$folder}/src/Users/EntryPoints/SignInMethods.php",
            "<?php\n\nuse Orbel\\SignIn\\SignInMethod;\n\nSignInMethod::passkey();\nSignInMethod::mfa();\n",
        );

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SignInMethod::passkey()');

        new AuthProject(UserPasskey::SETTINGS, $folder);
    }

    public function testForgetsTheRequestsThatNobodyAnswered(): void
    {
        $oldRows = array_column(new Passkey()->tables(), 'oldRows');

        self::assertEquals([null, new OldRows('passkey_challenges', 'id', 'expires_at')], $oldRows);
    }
}
