<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\CreatesAccounts;
use Orbel\SignIn\Emails\EmailAccounts;
use Orbel\SignIn\SignInWay;
use Override;

/** The codes by email. */
final class EmailOtp extends SignInWay
{
    use CreatesAccounts;

    /** @internal */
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

    /** @internal */
    #[Override]
    public function objects(AuthServices $services): array
    {
        return [
            SendEmailOtp::class => $this->sendOtp($services),
            SignInWithEmailOtp::class => $this->signIn($services),
        ];
    }

    /** @internal */
    public function sendOtp(AuthServices $services): SendEmailOtp
    {
        return new SendEmailOtp($services->sender, $this->accounts($services));
    }

    /** @internal */
    public function signIn(AuthServices $services): SignInWithEmailOtp
    {
        return new SignInWithEmailOtp($services->otpSignIn(SignInWithEmailOtp::class, $this->accounts($services)));
    }

    private function accounts(AuthServices $services): EmailAccounts
    {
        return new EmailAccounts($services->users, $this->creatorOf($services));
    }
}
