<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use libphonenumber\PhoneNumberUtil;
use LogicException;
use Orbel\Composition\Package\PackageTable;
use Orbel\Jobs\Listen;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\CreatesAccounts;
use Orbel\SignIn\Otps\Events\PhoneReplaced;
use Orbel\SignIn\Otps\Events\SmsOtpRequested;
use Orbel\SignIn\RequiredLibrary;
use Orbel\SignIn\SignInWay;
use Override;

/** The codes by SMS. */
final class SmsOtp extends SignInWay
{
    use CreatesAccounts;

    private const string TABLE = __DIR__ . '/../../stubs/create_user_phones.sql';

    private readonly Countries $countries;

    private int $perDay = 1_000;

    /**
     * @internal
     * @param list<string> $countries
     */
    public function __construct(array $countries)
    {
        RequiredLibrary::check(
            PhoneNumberUtil::class,
            'giggsey/libphonenumber-for-php-lite',
            'SignInMethod::smsOtp()',
        );
        $this->countries = Countries::of($countries);
    }

    /** Beyond this number, no code leaves by SMS any more: each one is paid. It is 1,000 without this word. */
    public function perDay(int $codes): self
    {
        if ($codes < 1) {
            throw new LogicException("SignInMethod::smsOtp()->perDay({$codes}) sends nothing. Write 1 or more (J28).");
        }

        $this->perDay = $codes;

        return $this;
    }

    /** @internal */
    #[Override]
    public function routes(): array
    {
        $codes = RouteCollector::in(static function (): void {
            Route::post('/v1/otps', SendSmsOtp::class, 202)->public()->outsideTransaction();
            Route::post('/v1/otp-sessions', SignInWithSmsOtp::class, 201)
                ->public()
                ->outsideTransaction()
                ->limitSignInAttempts('id');
        }, self::class)->routes;

        return [...$codes, ...$this->phoneRoutes()];
    }

    /**
     * @internal
     * @return list<Route>
     */
    public function phoneRoutes(): array
    {
        return RouteCollector::in(static function (): void {
            Route::post('/v1/phone/change', ChangePhone::class, 202)->outsideTransaction()->recentLogin();
            Route::post('/v1/phone/confirm', ConfirmPhone::class, 204)->outsideTransaction()->recentLogin();
        }, self::class)->routes;
    }

    /** @internal */
    #[Override]
    public function tables(): array
    {
        return [new PackageTable(self::TABLE, 'orbel add auth --with sms-otp')];
    }

    /** @internal */
    #[Override]
    public function events(): array
    {
        return [SmsOtpRequested::class, PhoneReplaced::class];
    }

    /** @internal */
    #[Override]
    public function listen(): void
    {
        Listen::to('SmsOtpRequested', SmsOtpNotification::class)->within('10 minutes');
        Listen::to('PhoneReplaced', PhoneReplacedNotification::class);
    }

    /** @internal */
    #[Override]
    public function endedByErasure(Transaction $transaction): array
    {
        return [new PhoneErasure($transaction)];
    }

    /** @internal */
    #[Override]
    public function objects(AuthServices $services): array
    {
        return $this->smsObjects($services)->all();
    }

    /** @internal */
    public function smsObjects(AuthServices $services): SmsObjects
    {
        return new SmsObjects(
            $services,
            $this->countries,
            new SmsPerDay($services->core->transaction, $this->perDay),
            $this->creatorOf($services),
        );
    }
}
