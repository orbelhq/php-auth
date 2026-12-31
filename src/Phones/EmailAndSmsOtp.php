<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Persistence\Transaction\Transaction;
use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\Otps\EmailOtp;
use Orbel\SignIn\SignInWay;
use Override;

/**
 * Two lines that share their addresses: one action answers for both.
 *
 * @internal
 */
final class EmailAndSmsOtp extends SignInWay
{
    public function __construct(private readonly EmailOtp $email, private readonly SmsOtp $sms) {}

    #[Override]
    public function routes(): array
    {
        $codes = RouteCollector::in(static function (): void {
            Route::post('/v1/otps', SendOtp::class, 202)->public()->outsideTransaction();
            Route::post('/v1/otp-sessions', SignInWithOtp::class, 201)
                ->public()
                ->outsideTransaction()
                ->limitSignInAttempts('id');
        }, self::class)->routes;

        return [...$codes, ...$this->sms->phoneRoutes()];
    }

    #[Override]
    public function tables(): array
    {
        return $this->sms->tables();
    }

    #[Override]
    public function events(): array
    {
        return $this->sms->events();
    }

    #[Override]
    public function listen(): void
    {
        $this->sms->listen();
    }

    #[Override]
    public function endedByErasure(Transaction $transaction): array
    {
        return $this->sms->endedByErasure($transaction);
    }

    #[Override]
    public function objects(AuthServices $services): array
    {
        $sms = $this->sms->smsObjects($services);

        return [
            ...$sms->all(),
            SendOtp::class => new SendOtp($this->email->sendOtp($services), $sms->sendOtp()),
            SignInWithOtp::class => new SignInWithOtp(
                $services->core->transaction,
                $this->email->signIn($services),
                $sms->signIn(),
            ),
        ];
    }
}
