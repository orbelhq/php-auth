<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use LogicException;
use Orbel\Composition\Package\PackageTable;
use Orbel\Persistence\Aggregate\Outbox;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\Security\NewSession;
use Orbel\Security\SignIn\FinishSignIn;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\Pins\SignInWithPin;
use Orbel\SignIn\RequiredLibrary;
use Orbel\SignIn\SignInWay;
use Override;
use Webauthn\PublicKeyCredential;

/** @internal */
final class Passkey extends SignInWay
{
    private const string STUBS = __DIR__ . '/../../stubs';

    private const string COMMAND = 'orbel add auth --with passkey';

    /** Somebody without a session can add neither a PIN nor a passkey. */
    private const array ONLY_AFTER_ANOTHER = [SignInWithPasskey::class, SignInWithPin::class, FinishSignIn::class];

    public function __construct()
    {
        RequiredLibrary::check(PublicKeyCredential::class, 'web-auth/webauthn-lib', 'SignInMethod::passkey()');
    }

    #[Override]
    public function routes(): array
    {
        return RouteCollector::in(static function (): void {
            Route::post('/v1/passkey-registrations', CreatePasskeyRegistration::class, 201)->recentLogin();
            Route::post('/v1/passkeys', AddPasskey::class, 201)->outsideTransaction()->recentLogin();
            Route::get('/v1/passkeys', ListPasskeys::class);
            Route::delete('/v1/passkeys/{passkeyId}', RemovePasskey::class)->recentLogin()->withoutIfMatch();
            Route::post('/v1/passkey-challenges', CreatePasskeyChallenge::class, 201)->public();
            Route::post('/v1/passkey-sessions', SignInWithPasskey::class, 201)
                ->public()
                ->outsideTransaction()
                ->limitSignInAttempts('id');
        }, self::class)->routes;
    }

    #[Override]
    public function checkRoutes(array $routes): void
    {
        $isAnotherWayIn = static fn(Route $route): bool => !in_array($route->action, self::ONLY_AFTER_ANOTHER, true)
            && in_array(NewSession::class, $route->call()?->shown() ?? [], true);

        if (!array_any($routes, $isAnotherWayIn)) {
            throw new LogicException(
                'A passkey is added by a user who is signed in, and nothing here lets somebody in a first time. '
                . 'Write SignInMethod::emailOtp(); next to SignInMethod::passkey(), '
                . 'or a sign in with a password (J48).',
            );
        }
    }

    #[Override]
    public function tables(): array
    {
        return [
            new PackageTable(self::STUBS . '/create_passkeys.sql', self::COMMAND),
            new PackageTable(
                self::STUBS . '/create_passkey_challenges.sql',
                self::COMMAND,
                PasskeyChallenges::oldRows(),
            ),
        ];
    }

    #[Override]
    public function accountParts(Transaction $transaction): array
    {
        return [new PasskeyChallenges($transaction)];
    }

    #[Override]
    public function endedByNewPassword(Transaction $transaction, Outbox $outbox): array
    {
        return [new PasskeyRevocation($transaction)];
    }

    #[Override]
    public function objects(AuthServices $services): array
    {
        return new PasskeyObjects($services)->all();
    }
}
