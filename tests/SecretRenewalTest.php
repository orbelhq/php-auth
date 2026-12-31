<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Application\Json;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\Authenticators\Authenticators;
use Orbel\SignIn\Authenticators\Totp;
use Orbel\SignIn\AuthKeys;
use Orbel\SignIn\SecretRenewal;
use Orbel\SignIn\Tests\Authenticators\UserApp;
use Orbel\SignIn\Tests\IdTokens\AppleAccount;
use Orbel\SignIn\Tests\IdTokens\PlayedCompany;
use Orbel\SignIn\Tests\IdTokens\UserIdToken;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use RuntimeException;

#[RunTestsInSeparateProcesses]
final class SecretRenewalTest extends TestCase
{
    private const string OLD = 'the-old-key-of-the-codes-32-char';

    private const string NEW = 'the-new-key-of-the-codes-32-char';

    /** One batch, then two: 1,000 applications at once. */
    #[TestWith([1], '1 application')]
    #[TestWith([1001], '1,001 applications')]
    public function testLetsTheOldKeyGo(int $applications): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $transaction = new AuthDatabase($project)->transaction;
        self::add($transaction, $applications);

        self::renewal($transaction, self::NEW . ',' . self::OLD)->run();

        $secrets = AuthKeys::of(self::NEW)->secretsFor('test');
        $kept = $project->column('SELECT secret FROM authenticators');
        $read = array_map(static fn(mixed $secret): string => $secrets->decrypt(Json::text($secret)), $kept);
        self::assertSame(array_fill(0, $applications, 'secret'), $read);
    }

    public function testRunsWithEachMigration(): void
    {
        $folder = WitnessFolder::of('mfa');
        $project = new AuthProject(['AUTH_KEY' => self::OLD], $folder);
        $app = UserApp::addedTo($project);

        $renewed = ['AUTH_KEY' => self::NEW . ',' . self::OLD, 'DATABASE_URL' => $project->database];
        new AuthProject($renewed, $folder);
        $kept = Json::text($project->column('SELECT secret FROM authenticators')[0] ?? '');

        self::assertSame($app->secret, Totp::text(AuthKeys::of(self::NEW)->secretsFor('auth secrets')->decrypt($kept)));
    }

    /** The last servers of each step run beside the first ones of the next step. */
    #[TestWith([self::OLD, self::OLD . ',' . self::NEW], 'when every server learns the new key')]
    #[TestWith([self::OLD . ',' . self::NEW, self::NEW . ',' . self::OLD], 'when the new key encrypts')]
    #[TestWith([self::NEW . ',' . self::OLD, self::NEW], 'when the old key goes')]
    public function testCutsNobodyBetweenTwoServers(string $before, string $after): void
    {
        $folder = WitnessFolder::of('mfa');
        $first = new AuthProject(['AUTH_KEY' => $before], $folder);
        $app = UserApp::addedTo($first);

        $second = new AuthProject(['AUTH_KEY' => $after, 'DATABASE_URL' => $first->database], $folder);

        self::assertSame(201, $app->signIn($app->code())->status);
        self::assertSame(201, $app->on($second)->signIn($app->code(steps: 1))->status);
    }

    /** Apple still waits to know who leaves, whatever the key and the lines became. */
    #[TestWith(['apple'], 'with its button')]
    #[TestWith(['emailOtp'], 'without its button')]
    public function testRenewsTheTokenOfApple(string $line): void
    {
        $settings = new AppleAccount()->settings() + UserIdToken::SETTINGS;
        $folder = UserIdToken::folder('google-and-apple');
        $project = new AuthProject($settings, $folder);
        UserIdToken::of($project, UserIdToken::APPLE)->signIn('the-code');
        $code = "<?php\n\nOrbel\\SignIn\\SignInMethod::{$line}();\n";
        file_put_contents("{$folder}/src/Users/EntryPoints/SignInMethods.php", $code);

        $keys = self::NEW . ',' . AuthProject::KEY;
        new AuthProject(['AUTH_KEY' => $keys, 'DATABASE_URL' => $project->database] + $settings, $folder);

        $kept = Json::text($project->column('SELECT apple_token FROM account_links')[0] ?? '');
        self::assertSame(
            PlayedCompany::REFRESH_TOKEN,
            AuthKeys::of(self::NEW)->secretsFor('auth secrets')->decrypt($kept),
        );
    }

    public function testRefusesToLoseATokenOfApple(): void
    {
        $project = UserIdToken::project(settings: new AppleAccount()->settings());
        UserIdToken::of($project, UserIdToken::APPLE)->signIn('the-code');
        $secrets = AuthKeys::of(self::NEW)->secretsFor('auth secrets');

        $this->expectExceptionMessage('AUTH_KEY');

        SecretRenewal::ofAppleTokens(new AuthDatabase($project)->transaction, $secrets)->run();
    }

    public function testChangesNothingTheSecondTime(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $transaction = new AuthDatabase($project)->transaction;
        self::add($transaction, 2);
        $before = $project->column('SELECT secret FROM authenticators');

        self::renewal($transaction, self::OLD)->run();

        self::assertSame($before, $project->column('SELECT secret FROM authenticators'));
    }

    /** The lost one is in the second batch: the servers that still have the old key go on with the first one. */
    public function testRefusesToLoseAnApplication(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $transaction = new AuthDatabase($project)->transaction;
        self::add($transaction, 1_001);
        $transaction->run(static fn(): int => $transaction->execute(
            "UPDATE authenticators SET secret = 'lost' WHERE id = (SELECT MAX(id) FROM authenticators)",
        ));
        $before = $project->column('SELECT secret FROM authenticators');

        try {
            self::renewal($transaction, self::NEW . ',' . self::OLD)->run();
            self::fail('The migration succeeded.');
        } catch (RuntimeException $refusal) {
            self::assertStringContainsString('AUTH_KEY', $refusal->getMessage());
        }

        self::assertSame($before, $project->column('SELECT secret FROM authenticators'));
    }

    public function testReadsManyApplicationsTogether(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('mfa'));
        $transaction = new AuthDatabase($project)->transaction;
        self::add($transaction, 10);
        $few = $project->statementsOf(self::renewal($transaction, self::NEW . ',' . self::OLD)->run(...));
        self::add($transaction, 990);

        $many = $project->statementsOf(self::renewal($transaction, self::NEW . ',' . self::OLD)->run(...));

        self::assertSame($few, $many);
    }

    private static function add(Transaction $transaction, int $applications): void
    {
        $authenticators = new Authenticators($transaction, AuthKeys::of(self::OLD)->secretsFor('test'));

        $transaction->run(static function () use ($authenticators, $applications): void {
            for ($user = 1; $user <= $applications; $user++) {
                $authenticators->add("{$applications}-{$user}", 'secret');
            }
        });
    }

    private static function renewal(Transaction $transaction, string $keys): SecretRenewal
    {
        return SecretRenewal::ofAuthenticators($transaction, AuthKeys::of($keys)->secretsFor('test'));
    }
}
