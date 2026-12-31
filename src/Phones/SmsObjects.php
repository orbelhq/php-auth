<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\SignIn\AuthServices;

/**
 * What the codes by SMS run.
 *
 * @internal
 */
final readonly class SmsObjects
{
    private SmsOtpSender $sender;

    public function __construct(private AuthServices $services, private Countries $countries, int $perDay)
    {
        $limit = new SmsPerDay($services->core->transaction, $perDay);
        $this->sender = new SmsOtpSender($services->sender, $countries, $limit);
    }

    /** @return array<class-string, object> */
    public function all(): array
    {
        $core = $this->services->core;
        $service = $this->services->settings->service;

        return [
            SendSmsOtp::class => $this->sendOtp(),
            SignInWithSmsOtp::class => $this->signIn(),
            ChangePhone::class => new ChangePhone($this->sender),
            ConfirmPhone::class => new ConfirmPhone(
                $this->services->contactChange(ConfirmPhone::class),
                $this->change(),
            ),
            SmsOtpNotification::class => new SmsOtpNotification($core->transaction, $this->services->codes, $service),
            PhoneReplacedNotification::class => new PhoneReplacedNotification($core->transaction, $service),
        ];
    }

    public function sendOtp(): SendSmsOtp
    {
        return new SendSmsOtp($this->sender, new Phones($this->services->core->transaction));
    }

    public function signIn(): SignInWithSmsOtp
    {
        return new SignInWithSmsOtp($this->services->otpSignIn(SignInWithSmsOtp::class));
    }

    private function change(): PhoneChange
    {
        return new PhoneChange(new Phones($this->services->core->transaction), $this->countries);
    }
}
