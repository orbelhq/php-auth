<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class ListPasskeysTest extends TestCase
{
    public function testShowsWhenAPasskeyWasAddedAndLastServed(): void
    {
        $project = UserPasskey::project();
        $token = $project->signIn();
        $first = UserPasskey::addedTo($project, $token);
        $project->clock->advance('1 minute');
        UserPasskey::addedTo($project, $token);
        $project->clock->advance('1 minute');
        $first->signIn();

        $shown = self::shownTo($project, $token);

        self::assertSame(['2030-01-07T12:00:00.000Z', '2030-01-07T12:01:00.000Z'], array_column($shown, 'createdAt'));
        self::assertSame(['2030-01-07T12:02:00.000Z', null], array_column($shown, 'lastUsedAt'));
        self::assertSame([UserPasskey::NAME, UserPasskey::NAME], array_column($shown, 'name'));
    }

    public function testShowsNothingOfAnotherUser(): void
    {
        $project = UserPasskey::project();
        UserPasskey::addedTo($project, $project->signIn());
        $project->post('/v1/users', ['email' => 'tom@example.com', 'password' => AuthProject::PASSWORD]);

        self::assertSame([], self::shownTo($project, $project->signIn(email: 'tom@example.com')));
    }

    /** @return array<mixed> */
    private static function shownTo(AuthProject $project, string $token): array
    {
        $items = $project->get('/v1/passkeys', $token)->body['items'] ?? null;

        return is_array($items) ? $items : ['no list'];
    }
}
