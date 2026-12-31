<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Authenticators;

use Orbel\Application\Json;
use Orbel\Persistence\Transaction;
use Orbel\SignIn\Authenticators\AuthenticatorRenewal;
use Orbel\SignIn\Authenticators\Authenticators;
use Orbel\SignIn\Authenticators\Totp;
use Orbel\SignIn\AuthKeys;
use Orbel\SignIn\Tests\AuthDatabase;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use RuntimeException;

#[RunTestsInSeparateProcesses]
final class AuthenticatorRenewalTest extends TestCase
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

    private static function renewal(Transaction $transaction, string $keys): AuthenticatorRenewal
    {
        return new AuthenticatorRenewal($transaction, AuthKeys::of($keys)->secretsFor('test'));
    }
}
