<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Orbel\Http\Client\Http;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class ProviderKeysTest extends TestCase
{
    public function testReadsTheKeysOnceForManyTokens(): void
    {
        $user = UserIdToken::of(UserIdToken::project());

        $user->signIn();
        $user->signIn();

        self::assertSame(['https://www.googleapis.com/oauth2/v3/certs'], self::calledAddresses());
    }

    public function testReadsTheKeysOfApple(): void
    {
        UserIdToken::of(UserIdToken::project(), UserIdToken::APPLE)->signIn();

        self::assertSame(['https://appleid.apple.com/auth/keys'], self::calledAddresses());
    }

    /** Google changes its keys often. A stranger who invents names never makes this server call it each time. */
    public function testReadsThemAgainForANewKeyOnceAMinute(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->signIn();
        $new = new PlayedCompany('key-2');
        $new->answer();

        $user->project->clock->advance('59 seconds');
        self::assertSame('wrong_id_token', $user->signedBy($new)->signIn()->code);
        self::assertSame([], self::calledAddresses());
        $user->project->clock->advance('1 second');
        self::assertSame(201, $user->signedBy($new)->signIn()->status);
    }

    public function testAnswersThatTheCompanyIsAbsent(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->company->answer(500);

        self::assertSame(503, $user->signIn()->status);
        $user->company->answer();
        self::assertSame(201, $user->signIn()->status);
    }

    public function testWaitsForTheRequestThatReadsThem(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        apcu_store('auth:reading-keys:google', true, 1);

        self::assertSame(503, $user->signIn()->status);
        self::assertSame([], self::calledAddresses());
    }

    /** @return list<string> */
    private static function calledAddresses(): array
    {
        return array_column(Http::sent(), 'url');
    }
}
