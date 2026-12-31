<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Pins;

use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class RemovePinTest extends TestCase
{
    public function testRemovesAPinForItsOwnerOnly(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('pins'));
        $token = $project->signIn();
        $pin = DevicePin::addedTo($project, $token);
        $project->post('/v1/users', ['email' => 'tom@example.com', 'password' => AuthProject::PASSWORD]);

        $stranger = $project->delete("/v1/pins/{$pin->id}", $project->signIn(email: 'tom@example.com'));

        self::assertSame([404, 'pin_not_found'], [$stranger->status, $stranger->code]);
        self::assertSame(201, $pin->signIn()->status);
        self::assertSame(204, $project->delete("/v1/pins/{$pin->id}", $token)->status);
        self::assertSame('wrong_pin', $pin->signIn()->code);
    }
}
