<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Pins;

use Orbel\Http\Message\Problem;
use Orbel\SignIn\Pins\Pins;
use Orbel\SignIn\Tests\AuthDatabase;
use Orbel\SignIn\Tests\Authenticators\UserApp;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class PinsTest extends TestCase
{
    public function testAcceptsTheFifthTry(): void
    {
        $pin = self::pinOfAda();
        $pin->giveWrongDigits(4);

        self::assertSame(201, $pin->signIn()->status);
    }

    public function testErasesAPinAfterFiveErrorsInARow(): void
    {
        $project = self::project();
        $pin = DevicePin::addedTo($project, $project->signIn());
        $pin->giveWrongDigits(5);

        $refused = $pin->signIn();

        self::assertSame([401, 'wrong_pin'], [$refused->status, $refused->code]);
        self::assertSame([], $project->column('SELECT id FROM pins'));
    }

    public function testForgetsTheErrorsOnceThePinIsRight(): void
    {
        $pin = self::pinOfAda();
        $pin->giveWrongDigits(4);
        $pin->signIn();
        $pin->giveWrongDigits(4);

        self::assertSame(201, $pin->signIn()->status);
    }

    public function testKeepsARightPinWhenTheSessionsDoNotAnswer(): void
    {
        $project = self::project();
        $pin = DevicePin::addedTo($project, $project->signIn());
        $project->change('ALTER TABLE user_sessions RENAME TO gone');
        $statuses = array_map(static fn(): int => $pin->signIn()->status, range(1, 6));
        $project->change('ALTER TABLE gone RENAME TO user_sessions');

        self::assertSame(array_fill(0, 6, 500), $statuses);
        self::assertSame(201, $pin->signIn()->status);
    }

    public function testKeepsNeitherTheKeyOfTheDeviceNorThePin(): void
    {
        $project = self::project();
        $pin = DevicePin::addedTo($project, $project->signIn());

        $kept = $project->column('SELECT key_hash || pin_hash FROM pins');

        self::assertSame(64, strlen($pin->key));
        self::assertSame([hash('sha256', $pin->key) . hash_hmac('sha256', DevicePin::DIGITS, $pin->key)], $kept);
    }

    /** The digits were right, and the sessions of this user end before this one opens. */
    public function testOpensNothingWhenThePinWasRemovedMeanwhile(): void
    {
        $transaction = new AuthDatabase(self::project())->transaction;

        $this->expectException(Problem::class);
        $this->expectExceptionMessage('PIN');

        $transaction->run(static fn() => new Pins($transaction, isMfaAsked: false)->accept('gone'));
    }

    public function testEndsWithTheSessions(): void
    {
        $project = self::project();
        $token = $project->signIn();
        $pin = DevicePin::addedTo($project, $token);
        $project->clock->advance('1 second');

        $project->post('/v1/password/change', ['newPassword' => 'marble-lantern-77'], $token);
        $project->clock->advance('1 second');

        self::assertSame('wrong_pin', $pin->signIn()->code);
    }

    /** Somebody who had stolen the account before could keep this way in (J45). */
    public function testDoesNotServeAnyMoreWhenTheProjectThenAsksTheMfa(): void
    {
        $folder = WitnessFolder::of('pins');
        $project = new AuthProject(folder: $folder);
        $pin = DevicePin::addedTo($project, $project->signIn());

        WitnessFolder::change($folder, 'mfa');
        $later = new AuthProject(['DATABASE_URL' => $project->database], $folder);
        $fields = ['deviceKey' => $pin->key, 'pin' => DevicePin::DIGITS];

        self::assertSame('wrong_pin', $later->post('/v1/pin-sessions', $fields)->code);
    }

    public function testServesWhenItWasAddedWithTheMfa(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $pin = DevicePin::addedTo($project, UserApp::addedTo($project)->openSession());

        self::assertSame(201, $pin->signIn()->status);
    }

    private static function project(): AuthProject
    {
        return new AuthProject(folder: WitnessFolder::of('pins'));
    }

    private static function pinOfAda(): DevicePin
    {
        $project = self::project();

        return DevicePin::addedTo($project, $project->signIn());
    }
}
