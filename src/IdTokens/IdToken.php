<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Firebase\JWT\JWT;
use Orbel\Jobs\Listen;
use Orbel\Package\PackageTable;
use Orbel\Persistence\Outbox;
use Orbel\Persistence\Transaction;
use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\IdTokens\Events\AppleLinkRemoved;
use Orbel\SignIn\RequiredLibrary;
use Orbel\SignIn\SecretRenewal;
use Orbel\SignIn\Secrets;
use Orbel\SignIn\SignInWay;
use Override;

/** The button of Google or of Apple. */
final class IdToken extends SignInWay
{
    private const string STUBS = __DIR__ . '/../../stubs';

    /** @var array<string, bool> whether each provider creates accounts */
    private array $providers;

    /** @internal */
    public function __construct(IdentityProvider $provider)
    {
        RequiredLibrary::check(JWT::class, 'firebase/php-jwt', "SignInMethod::{$provider->value}()");
        $this->providers = [$provider->value => false];
    }

    /** The first right token of somebody who has no account creates it, with the `UserCreator` of the project. */
    public function createsAccount(): self
    {
        $this->providers = array_map(static fn(): bool => true, $this->providers);

        return $this;
    }

    /**
     * Google and Apple share their addresses.
     *
     * @internal
     */
    public function with(self $other): self
    {
        return clone($this, ['providers' => $this->providers + $other->providers]);
    }

    /** @internal */
    #[Override]
    public function routes(): array
    {
        return RouteCollector::in(static function (): void {
            Route::post('/v1/id-token-nonces', CreateNonce::class, 201)->public();
            Route::post('/v1/id-token-sessions', SignInWithIdToken::class, 201)
                ->public()
                ->outsideTransaction()
                ->limitSignInAttempts('idToken');
            Route::post('/v1/account-links', AddAccountLink::class, 201)->outsideTransaction()->recentLogin();
            Route::get('/v1/account-links', ListAccountLinks::class);
            Route::delete('/v1/account-links/{linkId}', RemoveAccountLink::class)->recentLogin()->withoutIfMatch();
        }, self::class)->routes;
    }

    /** @internal */
    #[Override]
    public function tables(): array
    {
        $command = 'orbel add auth --with ' . array_key_first($this->providers);

        return [
            new PackageTable(self::STUBS . '/create_account_links.sql', $command),
            new PackageTable(self::STUBS . '/create_id_token_nonces.sql', $command, Nonces::oldRows()),
        ];
    }

    /** @internal */
    #[Override]
    public function events(): array
    {
        return [AppleLinkRemoved::class];
    }

    /** @internal */
    #[Override]
    public function listen(): void
    {
        Listen::to('AppleLinkRemoved', RevokeAppleToken::class)->outsideTransaction();
    }

    /** @internal */
    #[Override]
    public function endedByNewPassword(Transaction $transaction, Outbox $outbox): array
    {
        return [new AccountLinks($transaction, $outbox)];
    }

    /** @internal */
    #[Override]
    public function renewals(Transaction $transaction, Secrets $secrets): array
    {
        return [SecretRenewal::ofAppleTokens($transaction, $secrets)];
    }

    /** @internal */
    #[Override]
    public function objects(AuthServices $services): array
    {
        return new IdTokenObjects($services, $this->providers)->all();
    }
}
