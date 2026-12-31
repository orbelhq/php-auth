<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Orbel\Http\Client\Http;
use Orbel\SignIn\IdTokens\PublishedKeys;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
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

    public function testCallsAnAbsentCompanyOnceAMinuteToo(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->company->answer(500);

        self::assertSame(503, $user->signIn()->status);
        $user->company->answer();
        $start = hrtime(true);
        self::assertSame(503, $user->signIn()->status);
        self::assertLessThan(1_000_000_000, hrtime(true) - $start);
        self::assertSame([], self::calledAddresses());
        $user->project->clock->advance('60 seconds');
        self::assertSame(201, $user->signIn()->status);
    }

    /** Known keys still serve, and a stranger who invents names does not make this server call each time. */
    public function testReadsThemOnceAMinuteAlsoWhenTheCompanyFails(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->signIn();
        $stranger = $user->signedBy(new PlayedCompany('invented'));
        $user->project->clock->advance('60 seconds');
        $user->company->answer(500);

        self::assertSame([503, 503], [$stranger->signIn()->status, $stranger->signIn()->status]);
        self::assertCount(1, self::calledAddresses());
        self::assertSame(201, $user->signIn()->status);
        $user->company->answer();
        $user->project->clock->advance('60 seconds');
        self::assertSame(401, $stranger->signIn()->status);
    }

    public function testKeepsTheKnownKeysWhenAnAnswerHoldsNone(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->signIn();
        $user->project->clock->advance('60 seconds');
        Http::fake(body: ['maintenance' => true]);

        self::assertSame(503, $user->signedBy(new PlayedCompany('key-2'))->signIn()->status);
        self::assertSame(201, $user->signIn()->status);
    }

    /** A stranger would keep every thread of the server while a silent company answers nothing. */
    public function testWaitsForNobodyWhenItKnowsSomeKeys(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->signIn();
        $user->project->clock->advance('60 seconds');
        self::anotherRequestReads($user);
        $start = hrtime(true);

        self::assertSame(503, $user->signedBy(new PlayedCompany('invented'))->signIn()->status);
        self::assertSame(201, $user->signIn()->status);
        self::assertLessThan(2, (hrtime(true) - $start) / 1_000_000_000);
    }

    /** The second one knows that the first one waited for nothing. */
    public function testWaitsAMomentForTheFirstKeys(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        self::anotherRequestReads($user);
        $start = hrtime(true);

        $answers = [$user->signIn()->status, $user->signIn()->status];

        self::assertSame([503, 503], $answers);
        self::assertEqualsWithDelta(3, (hrtime(true) - $start) / 1_000_000_000, 1);
        self::assertSame([], self::calledAddresses());
    }

    private static function anotherRequestReads(UserIdToken $user): void
    {
        $minute = intdiv($user->project->clock->now()->getTimestamp(), 60);
        apcu_store("auth:turn:{$minute}:google", true, 60);
    }

    #[TestWith(['59 minutes', 0])]
    #[TestWith(['60 minutes', 1])]
    public function testKeepsThemAnHour(string $waited, int $calls): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->signIn();
        $user->company->answer();

        $user->project->clock->advance($waited);
        $user->signIn();

        self::assertCount($calls, self::calledAddresses());
    }

    public function testKeepsTheNewestKeysWhenAnOldAnswerComesLate(): void
    {
        $late = UserIdToken::of(UserIdToken::project());
        $new = new PlayedCompany('key-2');
        $minute = intdiv($late->project->clock->now()->getTimestamp(), 60);
        apcu_store('auth:keys:google', PublishedKeys::of(['keys' => [$new->published()]], $minute + 1));

        $late->signIn();

        self::assertSame(201, $late->signedBy($new)->signIn()->status);
    }

    /** @return list<string> */
    private static function calledAddresses(): array
    {
        return array_column(Http::sent(), 'url');
    }
}
