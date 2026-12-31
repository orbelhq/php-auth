<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use LogicException;
use Orbel\Application\Json;
use Orbel\SignIn\Tests\Authenticators\UserApp;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class SignInWithIdTokenTest extends TestCase
{
    private const string ACCOUNTS = "SELECT COALESCE(email, 'none') FROM users ORDER BY email DESC";

    /** @param array<string, mixed> $claims */
    #[TestWith([UserIdToken::GOOGLE, 'google'], 'google')]
    #[TestWith([['iss' => 'accounts.google.com'] + UserIdToken::GOOGLE, 'google'], 'google, by its short name')]
    #[TestWith([['aud' => 'ios.apps.googleusercontent.com'] + UserIdToken::GOOGLE, 'google'], 'another application')]
    #[TestWith([UserIdToken::APPLE, 'apple'], 'apple')]
    public function testOpensASessionThatSaysHow(array $claims, string $method): void
    {
        $project = UserIdToken::project();

        $answer = UserIdToken::of($project, $claims)->signIn();

        self::assertSame(201, $answer->status);
        self::assertSame([$method], $project->column('SELECT method FROM user_sessions'));
    }

    #[DataProviderExternal(WrongIdToken::class, 'all')]
    public function testRefusesWhatNoHonestButtonGives(WrongIdToken $wrong): void
    {
        $user = UserIdToken::of(UserIdToken::project());

        $refused = $user->send($wrong->of($user));

        self::assertSame([401, 'wrong_id_token'], [$refused->status, $refused->code]);
        self::assertSame(1, $user->project->logs->count('authn_login_fail'));
        self::assertStringNotContainsString(UserIdToken::GOOGLE['email'], $user->project->logs->text());
    }

    /** @param array<string, mixed> $claims */
    #[DataProviderExternal(WrongIdToken::class, 'claims')]
    public function testRefusesATokenForSomethingElse(array $claims): void
    {
        $user = UserIdToken::of(UserIdToken::project());

        self::assertSame('wrong_id_token', $user->with($claims)->signIn()->code);
        self::assertSame(1, $user->project->logs->count('authn_login_fail'));
    }

    public function testAcceptsAClockThatIsAlmostRight(): void
    {
        $user = UserIdToken::of(UserIdToken::project());

        self::assertSame(201, $user->with(['iat' => time() - 3_600, 'exp' => time() - 30])->signIn()->status);
    }

    public function testTakesATokenOnce(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $token = $user->token();
        $user->send($token);

        self::assertSame('wrong_id_token', $user->send($token)->code);
    }

    public function testKeepsANonceTenMinutes(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        [$inTime, $tooLate] = [$user->token(), $user->token()];

        $user->project->clock->advance('599 seconds');
        self::assertSame(201, $user->send($inTime)->status);
        $user->project->clock->advance('1 second');
        self::assertSame('wrong_id_token', $user->send($tooLate)->code);
    }

    public function testShowsAnIdentifierThatNeverGivesTheNonce(): void
    {
        $given = UserIdToken::project()->post('/v1/id-token-nonces')->body;

        self::assertSame(hash('sha256', Json::text($given['nonce'] ?? '')), $given['id'] ?? '');
    }

    /** By its identifier: the email of an account of Google can change. */
    public function testFindsTheSamePersonAgain(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->signIn();
        $user->project->clock->advance('1 second');

        self::assertSame(201, $user->with(['email' => 'thomas@gmail.com'])->signIn()->status);
        self::assertSame([1], $user->project->column('SELECT COUNT(DISTINCT user_id) FROM user_sessions'));
    }

    /** @param array<string, mixed> $claims */
    #[TestWith([UserIdToken::GOOGLE, 'tom@gmail.com'], 'a mailbox of google')]
    #[TestWith([['email' => 'Tom@Gmail.com'] + UserIdToken::GOOGLE, 'tom@gmail.com'], 'capital letters')]
    #[TestWith([['email' => 'tom@acme.com', 'hd' => 'Acme.com'] + UserIdToken::GOOGLE, 'tom@acme.com'], 'a workspace')]
    #[TestWith([['email' => 'tom@acme.com', 'hd' => 'other.com'] + UserIdToken::GOOGLE, 'none'], 'another workspace')]
    #[TestWith([['email' => 'tom@acme.com'] + UserIdToken::GOOGLE, 'none'], 'a mailbox that google does not hold')]
    #[TestWith([['email_verified' => false] + UserIdToken::GOOGLE, 'none'], 'an email that nobody checked')]
    #[TestWith([['email' => null] + UserIdToken::GOOGLE, 'none'], 'no email')]
    #[TestWith([UserIdToken::APPLE, 'tom@privaterelay.appleid.com'], 'a hidden email')]
    #[TestWith([['email' => 'tom@icloud.com'] + UserIdToken::APPLE, 'tom@icloud.com'], 'a mailbox of apple')]
    #[TestWith([['email' => 'tom@gmail.com'] + UserIdToken::APPLE, 'none'], 'a mailbox that apple does not hold')]
    public function testOnlyKeepsAnEmailThatIsProved(array $claims, string $email): void
    {
        $project = UserIdToken::project();

        UserIdToken::of($project, $claims)->signIn();

        self::assertContains($email, $project->column(self::ACCOUNTS));
        self::assertCount(2, $project->column(self::ACCOUNTS));
    }

    public function testNeverOpensAnAccountByItsEmail(): void
    {
        $project = UserIdToken::project();
        $project->post('/v1/users', ['email' => UserIdToken::GOOGLE['email']]);

        $refused = UserIdToken::of($project)->signIn();

        self::assertSame([409, 'account_exists'], [$refused->status, $refused->code]);
    }

    public function testCreatesNoAccountWithoutTheLineThatAsksIt(): void
    {
        $refused = UserIdToken::of(UserIdToken::project('google-for-known-users'))->signIn();

        self::assertSame([401, 'account_not_linked'], [$refused->status, $refused->code]);
    }

    public function testRefusesACompanyThatNoLineNames(): void
    {
        $user = UserIdToken::of(UserIdToken::project('google-for-known-users'), UserIdToken::APPLE);

        self::assertSame('wrong_id_token', $user->signIn()->code);
    }

    public function testRefusesAUserWhoCannotSignInAnyMore(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $token = $user->openSession();
        $userId = Json::text($user->project->column('SELECT user_id FROM account_links')[0] ?? '');
        $user->project->post("/v1/users/{$userId}/suspend", token: $token);

        self::assertSame('user_suspended', $user->signIn()->code);
    }

    public function testAsksTheSecondProof(): void
    {
        $user = UserIdToken::of(UserIdToken::project('google-with-mfa'));
        $app = UserApp::addedTo($user->project);
        $user->link($app->openSession());
        $user->project->clock->advance('1 second');

        self::assertSame('totp', $user->signIn()->body['step'] ?? '');
    }

    public function testRefusesToCountForTwoProofs(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SignInWithIdToken');

        $folder = UserIdToken::folder('google-with-mfa');
        WitnessFolder::change($folder, 'faults/mfa-exemption-for-google');
        new AuthProject(UserIdToken::SETTINGS, $folder);
    }
}
