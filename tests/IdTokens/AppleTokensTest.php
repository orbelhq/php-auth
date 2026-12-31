<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Orbel\Application\Json;
use Orbel\Http\Client\Http;
use Orbel\Http\Client\HttpRequest;
use Orbel\Http\Client\ServiceFailed;
use Orbel\SignIn\AuthKeys;
use Orbel\SignIn\IdTokens\AccountLinks;
use Orbel\SignIn\IdTokens\AppleTokens;
use Orbel\SignIn\Tests\AuthDatabase;
use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Throwable;

#[RunTestsInSeparateProcesses]
final class AppleTokensTest extends TestCase
{
    private const string ASK = 'https://appleid.apple.com/auth/token';

    private const string REVOKE = 'https://appleid.apple.com/auth/revoke';

    private const string KEPT = 'SELECT apple_token FROM account_links';

    public function testAsksATokenForTheDayWhenThePersonLeaves(): void
    {
        $apple = new AppleAccount();
        $user = self::userOf($apple);

        $user->signIn('the-code');

        $form = self::callsTo(self::ASK)[0]->form ?? [];
        $secret = Json::text($form['client_secret'] ?? '');
        self::assertSame(
            ['grant_type' => 'authorization_code', 'code' => 'the-code', 'client_id' => 'com.example.dinners'],
            array_diff_key($form, ['client_secret' => true]),
        );
        self::assertSame('com.example.dinners', $apple->read($secret)['sub'] ?? '');
    }

    public function testKeepsTheTokenEncrypted(): void
    {
        $user = self::userOf(new AppleAccount());

        $user->signIn('the-code');

        $kept = Json::text($user->project->column(self::KEPT)[0] ?? '');
        self::assertNotSame('', $kept);
        self::assertStringNotContainsString(PlayedCompany::REFRESH_TOKEN, $kept);
    }

    public function testAsksOnce(): void
    {
        $user = self::userOf(new AppleAccount());
        $user->signIn('the-code');

        $user->signIn('another-code');

        self::assertCount(1, self::callsTo(self::ASK));
    }

    public function testAsksNothingWithoutACode(): void
    {
        self::userOf(new AppleAccount())->signIn();

        self::assertSame([], self::callsTo(self::ASK));
    }

    public function testAsksNothingOnTheMachineOfADeveloperWithoutAKey(): void
    {
        $user = UserIdToken::of(UserIdToken::project(), UserIdToken::APPLE);

        self::assertSame(201, $user->signIn('the-code')->status);
        self::assertSame([], self::callsTo(self::ASK));
    }

    public function testLetsThePersonEnterWhenAppleDoesNotAnswer(): void
    {
        $user = self::userOf(new AppleAccount());
        $user->signIn();
        $user->company->answer(500);

        self::assertSame(201, $user->signIn('the-code')->status);
        self::assertSame(1, $user->project->logs->count('exception'));
        $user->company->answer();
        $user->signIn('another-code');
        self::assertCount(1, self::callsTo(self::ASK));
    }

    public function testLetsThePersonEnterWhenAppleGivesNoToken(): void
    {
        $user = self::userOf(new AppleAccount());
        $user->signIn();
        Http::fake(body: ['error' => 'none']);

        self::assertSame(201, $user->signIn('the-code')->status);
        self::assertSame([null], $user->project->column(self::KEPT));
    }

    public function testTellsAppleThatThePersonLeft(): void
    {
        $user = self::userOf(new AppleAccount());
        self::leave($user);

        $user->project->messages();

        $form = self::callsTo(self::REVOKE)[0]->form ?? [];
        self::assertSame(
            ['token' => PlayedCompany::REFRESH_TOKEN, 'token_type_hint' => 'refresh_token'],
            array_intersect_key($form, ['token' => true, 'token_type_hint' => true]),
        );
        self::assertSame([], $user->project->column(self::KEPT));
    }

    public function testTellsAppleLaterWhenItDoesNotAnswer(): void
    {
        $user = self::userOf(new AppleAccount());
        self::leave($user);
        $user->company->answer(500);
        self::assertInstanceOf(ServiceFailed::class, self::failureOfTheJobs($user->project));
        $user->company->answer();

        $user->project->clock->advance('1 hour');
        $user->project->messages();

        self::assertCount(1, self::callsTo(self::REVOKE));
        self::assertSame([], $user->project->column(self::KEPT));
    }

    public function testKeepsTheTokenWhenTheProjectLostItsKey(): void
    {
        $folder = UserIdToken::folder('google-and-apple');
        $settings = new AppleAccount()->settings() + UserIdToken::SETTINGS;
        $user = UserIdToken::of(new AuthProject($settings, $folder), UserIdToken::APPLE);
        self::leave($user);

        $later = new AuthProject(['DATABASE_URL' => $user->project->database] + UserIdToken::SETTINGS, $folder);

        $failure = self::failureOfTheJobs($later);

        self::assertStringContainsString('APPLE_PRIVATE_KEY', $failure?->getMessage() ?? '');
        self::assertCount(1, $user->project->column(self::KEPT));
    }

    #[TestWith(['emailOtp'], 'and without the one of Google')]
    #[TestWith(['google'], 'and with the one of Google')]
    public function testTellsAppleWhenThePersonLeavesAProjectWithoutItsButton(string $line): void
    {
        $settings = new AppleAccount()->settings() + UserIdToken::SETTINGS;
        $folder = UserIdToken::folder('google-and-apple');
        $user = UserIdToken::of(new AuthProject($settings, $folder), UserIdToken::APPLE);
        $token = $user->openSession('the-code');
        file_put_contents(
            "{$folder}/src/Users/EntryPoints/SignInMethods.php",
            "<?php\n\nOrbel\\SignIn\\SignInMethod::{$line}();\n",
        );
        $later = new AuthProject(['DATABASE_URL' => $user->project->database] + $settings, $folder);

        self::erase($later, self::userIdOf($user), $token);
        $later->messages();

        self::assertCount(1, self::callsTo(self::REVOKE));
        self::assertSame([], $user->project->column(self::KEPT));
    }

    /** A job can run again after a power cut. */
    public function testTellsAppleNothingMoreOnceItKnows(): void
    {
        $user = self::userOf(new AppleAccount());
        $secrets = AuthKeys::of(AuthProject::KEY)->secretsFor('auth secrets');
        $transaction = new AuthDatabase($user->project)->transaction;
        $links = new AccountLinks($transaction, new ForgottenEvents());
        $tokens = new AppleTokens($transaction, $secrets, $links, null);

        $tokens->revoke('told-already');

        self::assertSame([], Http::sent());
    }

    public function testTellsAppleWhenThePersonLeavesWhileItAnswers(): void
    {
        $settings = new AppleAccount()->settings() + UserIdToken::SETTINGS;
        $apple = new SlowApple();
        $project = new AuthProject($settings, UserIdToken::folder('google-and-apple'), calls: $apple);
        $apple->meanwhile = static fn() => $project->change('DELETE FROM account_links');
        $user = UserIdToken::of($project, UserIdToken::APPLE);
        $user->signIn();
        Http::stopFaking();

        self::assertSame(201, $user->signIn('the-code')->status);
        $user->company->answer();
        $user->project->messages();

        self::assertSame(PlayedCompany::REFRESH_TOKEN, self::callsTo(self::REVOKE)[0]->form['token'] ?? '');
        self::assertSame([], $user->project->column(self::KEPT));
    }

    public function testLetsThePersonComeBackBeforeAppleKnows(): void
    {
        $user = self::userOf(new AppleAccount());
        self::leave($user);

        self::assertSame(201, $user->signIn('another-code')->status);
        $user->project->messages();
        self::assertCount(1, $user->project->column(self::KEPT));
    }

    private static function userOf(AppleAccount $apple): UserIdToken
    {
        return UserIdToken::of(UserIdToken::project(settings: $apple->settings()), UserIdToken::APPLE);
    }

    private static function failureOfTheJobs(AuthProject $project): ?Throwable
    {
        try {
            $project->messages();

            return null;
        } catch (Throwable $failure) {
            return $failure;
        }
    }

    /** The whole account goes: nothing else opens it. */
    private static function leave(UserIdToken $user): void
    {
        $token = $user->openSession('the-code');
        self::erase($user->project, self::userIdOf($user), $token);
    }

    private static function userIdOf(UserIdToken $user): string
    {
        return Json::text($user->project->column('SELECT user_id FROM account_links')[0] ?? '');
    }

    private static function erase(AuthProject $project, string $userId, string $token): void
    {
        $project->post("/v1/users/{$userId}/erase", ['isRefused' => false], $token);
    }

    /** @return list<HttpRequest> */
    private static function callsTo(string $url): array
    {
        return array_values(array_filter(
            Http::sent(),
            static fn(HttpRequest $request): bool => $request->url === $url,
        ));
    }
}
