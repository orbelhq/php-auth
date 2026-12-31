<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use LogicException;
use Orbel\Composition\Package\PackageTable;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\Security\SignIn\FinishSignIn;
use Orbel\Security\SignIn\Mfa;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\IdTokens\SignInWithIdToken;
use Orbel\SignIn\ResetMfa;
use Orbel\SignIn\SecretRenewal;
use Orbel\SignIn\Secrets;
use Orbel\SignIn\SignInWay;
use Override;

/** The second proof that each sign in then asks: the code of an application, or a recovery code. */
final class SecondProof extends SignInWay
{
    private const string STUBS = __DIR__ . '/../../stubs';

    private const string COMMAND = 'orbel add auth --with mfa';

    /** @var list<class-string> */
    private array $exempted = [];

    /**
     * These ways to sign in open a session without the second proof.
     *
     * @param class-string ...$actions such as `SignInWithPin::class`
     */
    public function exceptAfter(string ...$actions): self
    {
        if (in_array(SignInWithIdToken::class, $actions, true)) {
            throw new LogicException(
                'SignInMethod::mfa()->exceptAfter(SignInWithIdToken::class): Google and Apple count for one proof. '
                . 'Delete this exemption (J31).',
            );
        }

        $this->exempted = [...$this->exempted, ...array_values($actions)];

        return $this;
    }

    /** @internal */
    public function mfa(Transaction $transaction, Secrets $secrets): Mfa
    {
        return new Mfa(new Authenticators($transaction, $secrets), $this->exempted);
    }

    /** @internal */
    #[Override]
    public function renewals(Transaction $transaction, Secrets $secrets): array
    {
        return [SecretRenewal::ofAuthenticators($transaction, $secrets)];
    }

    /** @internal */
    #[Override]
    public function routes(): array
    {
        return RouteCollector::in(static function (): void {
            Route::post('/v1/authenticators', AddAuthenticator::class, 201)->public();
            Route::post('/v1/mfa-sessions', FinishSignIn::class, 201)->public()->outsideTransaction();
        }, self::class)->routes;
    }

    /** @internal */
    #[Override]
    public function tables(): array
    {
        return [
            new PackageTable(self::STUBS . '/create_authenticators.sql', self::COMMAND),
            new PackageTable(self::STUBS . '/create_recovery_codes.sql', self::COMMAND),
        ];
    }

    /**
     * The application stays asked after a new password (J32).
     *
     * @internal
     */
    #[Override]
    public function accountParts(Transaction $transaction): array
    {
        return [];
    }

    /** @internal */
    #[Override]
    public function endedByErasure(Transaction $transaction): array
    {
        return [new AuthenticatorErasure($transaction)];
    }

    /** @internal */
    #[Override]
    public function objects(AuthServices $services): array
    {
        $core = $services->core;
        $authenticators = new Authenticators($core->transaction, $services->settings->secrets());

        return [
            ...($core->secondProofs === null ? [] : [AddAuthenticator::class => new AddAuthenticator(
                $core->secondProofs,
                $authenticators,
                $services->users,
                $services->settings->service(),
            )]),
            ResetMfa::class => new ResetMfa(
                $core->transaction,
                $authenticators,
                $services->users,
                $core->project->sessionsFor(ResetMfa::class),
            ),
        ];
    }
}
