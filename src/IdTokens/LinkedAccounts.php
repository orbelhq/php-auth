<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Firebase\JWT\JWT;
use Orbel\Composition\Package\PackageTable;
use Orbel\Jobs\Listen;
use Orbel\Persistence\Aggregate\Outbox;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\AuthSettings;
use Orbel\SignIn\IdTokens\Events\AppleLinkRemoved;
use Orbel\SignIn\RequiredLibrary;
use Orbel\SignIn\SecretRenewal;
use Orbel\SignIn\Secrets;
use Orbel\SignIn\SignInMethods;
use Orbel\SignIn\SignInWay;
use Override;

/**
 * What the accounts linked with Google and Apple need, also once these lines left: Apple still waits to know who leaves
 * (J52).
 *
 * @internal
 */
final class LinkedAccounts extends SignInWay
{
    private const string STUB = __DIR__ . '/../../stubs/create_account_links.sql';

    private function __construct(private readonly AuthSettings $settings, private readonly string $line) {}

    /** @return list<self> none when nobody can have a linked account */
    public static function in(SignInMethods $methods, AuthSettings $settings): array
    {
        $line = array_find(['google', 'apple'], $methods->has(...));

        if ($line !== null) {
            return [new self($settings, $line)];
        }

        if ($settings->givenAppleKey() === null) {
            return [];
        }

        RequiredLibrary::check(JWT::class, 'firebase/php-jwt', 'APPLE_PRIVATE_KEY');

        return [new self($settings, 'apple')];
    }

    #[Override]
    public function routes(): array
    {
        return [];
    }

    #[Override]
    public function tables(): array
    {
        return [new PackageTable(self::STUB, "orbel add auth --with {$this->line}")];
    }

    #[Override]
    public function events(): array
    {
        return [AppleLinkRemoved::class];
    }

    #[Override]
    public function listen(): void
    {
        Listen::to('AppleLinkRemoved', RevokeAppleToken::class)->outsideTransaction();
    }

    #[Override]
    public function endedByNewPassword(Transaction $transaction, Outbox $outbox): array
    {
        return [new AccountLinks($transaction, $outbox)];
    }

    #[Override]
    public function renewals(Transaction $transaction, Secrets $secrets): array
    {
        return [SecretRenewal::ofAppleTokens($transaction, $secrets)];
    }

    #[Override]
    public function objects(AuthServices $services): array
    {
        $core = $services->core;
        $key = $this->settings->givenAppleKey();
        $links = new AccountLinks($core->transaction, $core->outbox);
        $apple = $key === null ? null : new AppleApi($key);

        return [RevokeAppleToken::class => new RevokeAppleToken(
            new AppleTokens($core->transaction, $this->settings->secrets(), $links, $apple),
        )];
    }
}
