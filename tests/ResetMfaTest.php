<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\Authenticators\UserApp;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class ResetMfaTest extends TestCase
{
    public function testAsksTheCodeOfTheTeamForAnotherApplication(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        UserApp::addedTo($project)->openSession();

        $code = self::reset($project);

        self::assertSame('wrong_enrollment_code', UserApp::addedTo($project)->added->code);
        self::assertSame(201, UserApp::addedTo($project, $code)->added->status);
    }

    public function testRemovesTheApplicationAndItsRecoveryCodes(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $app = UserApp::addedTo($project);
        $app->openSession();

        self::reset($project);

        self::assertSame('wrong_code', $app->signIn($app->code(steps: 1))->code);
        self::assertSame([0], $project->column('SELECT COUNT(*) FROM recovery_codes'));
    }

    public function testEndsTheSessions(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $token = UserApp::addedTo($project)->openSession();
        $project->clock->advance('1 second');

        self::reset($project);

        self::assertSame(401, $project->post('/v1/pins', ['pin' => '4826'], $token)->status);
    }

    public function testLeavesATraceWithoutTheCode(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));

        $code = self::reset($project);

        $id = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        self::assertSame(1, $project->logs->count('user_mfa_reset'));
        self::assertStringContainsString("\"user.target.id\":\"{$id}\"", $project->logs->text());
        self::assertStringNotContainsString($code, $project->logs->text());
    }

    public function testRefusesAUserWhoDoesNotExist(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));

        self::assertSame(404, $project->post('/v1/users/0197f1c2-0000-7000-8000-000000000000/reset-mfa')->status);
        self::assertSame(0, $project->logs->count('user_mfa_reset'));
    }

    private static function reset(AuthProject $project): string
    {
        $id = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        $answer = $project->post("/v1/users/{$id}/reset-mfa");
        $project->clock->advance('1 second');

        return Json::text($answer->body['enrollmentCode'] ?? '');
    }
}
