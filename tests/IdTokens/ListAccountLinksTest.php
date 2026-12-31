<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Orbel\Application\Json;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class ListAccountLinksTest extends TestCase
{
    public function testShowsTheLinksOfTheUserOnly(): void
    {
        $project = UserIdToken::project();
        $user = UserIdToken::of($project);
        $user->with(['sub' => 'eve', 'email' => null])->signIn();
        $token = $project->signIn();
        $added = $user->link($token)->body;

        $shown = $project->get('/v1/account-links', $token)->body['items'] ?? [];

        self::assertSame([$added], $shown);
        self::assertSame(['id', 'provider', 'createdAt'], array_keys($added));
    }

    public function testReadsManyLinksTogether(): void
    {
        $project = UserIdToken::project();
        $token = $project->signIn();
        $read = static fn() => $project->get('/v1/account-links', $token);
        $read();
        $few = $project->statementsOf($read);
        $user = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        $project->change('INSERT INTO account_links (id, provider, subject, user_id, created_at) '
            . 'WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) '
            . "SELECT printf('019b0000-0000-7000-8000-%012d', i), 'google', i, '{$user}', "
            . "'2026-12-31 00:00:00.000000' FROM n");

        self::assertSame($few, $project->statementsOf($read));
    }
}
