<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class AddAccountLinkTest extends TestCase
{
    public function testOpensTheAccountThatLinkedIt(): void
    {
        $user = UserIdToken::of(UserIdToken::project('google-for-known-users'));

        $added = $user->link($user->project->signIn());

        self::assertSame([201, 'google'], [$added->status, $added->body['provider'] ?? '']);
        self::assertSame(201, $user->signIn()->status);
        self::assertSame([1], $user->project->column('SELECT COUNT(DISTINCT user_id) FROM user_sessions'));
    }

    public function testRefusesAnAccountThatIsLinkedAlready(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->signIn();

        $refused = $user->link($user->project->signIn());

        self::assertSame([409, 'account_already_linked'], [$refused->status, $refused->code]);
    }

    public function testRefusesAWrongToken(): void
    {
        $user = UserIdToken::of(UserIdToken::project());

        $refused = $user->with(['aud' => 'com.example.other'])->link($user->project->signIn());

        self::assertSame([401, 'wrong_id_token'], [$refused->status, $refused->code]);
    }

    public function testAsksARecentSignIn(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $token = $user->project->signIn();
        $user->project->clock->advance('10 minutes');

        self::assertSame('recent_login_required', $user->link($token)->code);
    }
}
