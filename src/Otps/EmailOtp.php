<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\SignInWay;
use Override;

/** @internal */
final class EmailOtp extends SignInWay
{
    #[Override]
    public function routes(): array
    {
        return RouteCollector::in(static function (): void {
            Route::post('/v1/otps', SendEmailOtp::class, 202)->public()->outsideTransaction();
            Route::post('/v1/otp-sessions', SignInWithEmailOtp::class, 201)
                ->public()
                ->outsideTransaction()
                ->limitSignInAttempts('id');
        }, self::class)->routes;
    }

    #[Override]
    public function objects(AuthServices $services): array
    {
        return [
            SendEmailOtp::class => $this->sendOtp($services),
            SignInWithEmailOtp::class => $this->signIn($services),
        ];
    }

    public function sendOtp(AuthServices $services): SendEmailOtp
    {
        return new SendEmailOtp($services->sender, $services->users);
    }

    public function signIn(AuthServices $services): SignInWithEmailOtp
    {
        return new SignInWithEmailOtp($services->otpSignIn(SignInWithEmailOtp::class));
    }
}
