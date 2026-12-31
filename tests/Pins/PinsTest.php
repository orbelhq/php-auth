<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Pins;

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

    public function testKeepsNeitherTheKeyOfTheDeviceNorThePin(): void
    {
        $project = self::project();
        $pin = DevicePin::addedTo($project, $project->signIn());

        $kept = $project->column('SELECT key_hash || pin_hash FROM pins');

        self::assertSame(64, strlen($pin->key));
        self::assertSame([hash('sha256', $pin->key) . hash_hmac('sha256', DevicePin::DIGITS, $pin->key)], $kept);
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
