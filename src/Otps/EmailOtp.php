<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Persistence\Transaction;
use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\SignInWay;
use Override;

/** @internal */
final readonly class EmailOtp implements SignInWay
{
    #[Override]
    public function routes(): array
    {
        return RouteCollector::in(static function (): void {
            Route::post('/v1/otps', SendOtp::class, 202)->public()->outsideTransaction();
            Route::post('/v1/otp-sessions', SignInWithEmailOtp::class, 201)
                ->public()
                ->outsideTransaction()
                ->limitSignInAttempts('id');
        }, self::class)->routes;
    }

    /** The one of the codes is always there: a new password needs it too. */
    #[Override]
    public function tables(): array
    {
        return [];
    }

    #[Override]
    public function accountParts(Transaction $transaction): array
    {
        return [];
    }

    #[Override]
    public function objects(AuthServices $services): array
    {
        return [
            SendOtp::class => new SendOtp($services->sender, $services->users),
            SignInWithEmailOtp::class => new SignInWithEmailOtp(
                $services->core->transaction,
                $services->check,
                $services->otps,
                $services->users,
                $services->core->sessionsFor(SignInWithEmailOtp::class),
            ),
        ];
    }
}
