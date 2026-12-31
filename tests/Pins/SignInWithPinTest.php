<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Pins;

use Members\Users\Domain\Errors\EmailAlreadyUsed;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\ForgivingUsers;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class SignInWithPinTest extends TestCase
{
    public function testOpensASessionThatSaysHow(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('pins'));
        $pin = DevicePin::addedTo($project, $project->signIn());

        self::assertSame(201, $pin->signIn()->status);
        self::assertContains('pin', $project->column('SELECT method FROM user_sessions'));
    }

    public function testRefusesAUserWhoCannotSignInAnyMore(): void
    {
        $users = [UserProvider::class => new ForgivingUsers(new EmailAlreadyUsed())];
        $project = new AuthProject(folder: WitnessFolder::of('pins'), objects: $users);

        self::assertSame('email_already_used', DevicePin::addedTo($project, $project->signIn())->signIn()->code);
    }

    public function testWritesAWrongPinInTheLogsWithoutItsDigits(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('pins'));

        DevicePin::addedTo($project, $project->signIn())->giveWrongDigits(1);

        self::assertSame(1, $project->logs->count('authn_login_fail'));
        self::assertStringNotContainsString('48261738', $project->logs->text());
    }
}
