<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class RemovePasskeyTest extends TestCase
{
    public function testRemovesAPasskeyForItsOwnerOnly(): void
    {
        $project = UserPasskey::project();
        $ada = $project->signIn();
        $passkey = UserPasskey::addedTo($project, $ada);
        $address = '/v1/passkeys/' . self::onlyId($project);
        $project->post('/v1/users', ['email' => 'tom@example.com', 'password' => AuthProject::PASSWORD]);

        $refused = $project->delete($address, $project->signIn(email: 'tom@example.com'));

        self::assertSame([404, 'passkey_not_found'], [$refused->status, $refused->code]);
        self::assertSame(204, $project->delete($address, $ada)->status);
        self::assertSame('wrong_passkey', $passkey->signIn()->code);
    }

    public function testAsksARecentSignIn(): void
    {
        $project = UserPasskey::project();
        $ada = $project->signIn();
        UserPasskey::addedTo($project, $ada);
        $project->clock->advance('10 minutes');

        $refused = $project->delete('/v1/passkeys/' . self::onlyId($project), $ada);

        self::assertSame('recent_login_required', $refused->code);
    }

    private static function onlyId(AuthProject $project): string
    {
        $id = $project->column('SELECT id FROM passkeys')[0] ?? '';

        return is_string($id) ? $id : '';
    }
}
