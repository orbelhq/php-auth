<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Orbel\Application\Caller;
use Orbel\Application\Json;
use Orbel\Clock\SystemClock;
use Orbel\Config\Settings;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\Sessions;
use Orbel\Security\WrongCredentials;
use Orbel\SignIn\IdTokens\AccountLinks;
use Orbel\SignIn\IdTokens\AddAccountLink;
use Orbel\SignIn\IdTokens\AddAccountLinkInput;
use Orbel\SignIn\IdTokens\ClientIds;
use Orbel\SignIn\IdTokens\IdentityProvider;
use Orbel\SignIn\IdTokens\IdTokenCheck;
use Orbel\SignIn\IdTokens\IdTokenVerifier;
use Orbel\SignIn\IdTokens\Nonces;
use Orbel\SignIn\IdTokens\ProviderKeys;
use Orbel\SignIn\Tests\AuthDatabase;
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

    public function testKeepsTwentyLinksPerUser(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $token = $user->project->signIn();

        for ($number = 1; $number <= 19; $number++) {
            $user->with(['sub' => "account {$number}"])->link($token);
        }

        $last = [$user->link($token), $user->with(['sub' => 'account 21'])->link($token)];
        self::assertSame([201, 409], array_column($last, 'status'));
        self::assertSame('too_many_account_links', $last[1]->code);
        self::assertSame(201, $user->with(['sub' => 'of Tom', 'email' => 'other@gmail.com'])->signIn()->status);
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

    /** A thief can have a session while the owner chooses a new password. */
    public function testRefusesARequestThatBeganBeforeTheEndOfTheSessions(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $database = new AuthDatabase($user->project);
        $userId = Json::text($user->project->column('SELECT id FROM users')[0] ?? '');
        $sessions = $database->sessionsFor(AddAccountLink::class);
        $input = new AddAccountLinkInput();
        $input->idToken = $user->token();
        $caller = new Caller(new SystemClock()->now(), $userId);
        $database->transaction->run(static fn() => $sessions->endAll($userId));

        $this->expectException(WrongCredentials::class);

        self::adding($database->transaction, $sessions)->run($caller, $input);
    }

    private static function adding(Transaction $transaction, Sessions $sessions): AddAccountLink
    {
        $clientIds = ClientIds::read(new Settings(UserIdToken::SETTINGS), [IdentityProvider::Google]);

        return new AddAccountLink(
            $transaction,
            new IdTokenCheck(new IdTokenVerifier($clientIds, new ProviderKeys()), new Nonces($transaction)),
            new AccountLinks($transaction, new ForgottenEvents()),
            $sessions,
        );
    }
}
