<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Security\Limits\SqlCounter;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\UserCreator;

/**
 * What the codes by SMS run.
 *
 * @internal
 */
final readonly class SmsObjects
{
    private SmsOtpSender $sender;

    private Phones $phones;

    private PhoneAccounts $accounts;

    public function __construct(
        private AuthServices $services,
        private Countries $countries,
        SmsPerDay $limit,
        ?UserCreator $creator,
    ) {
        $this->sender = new SmsOtpSender($services->sender, $countries, $limit);
        $this->phones = new Phones($services->core->transaction);
        $this->accounts = new PhoneAccounts($this->phones, $creator);
    }

    /** @return array<class-string, object> */
    public function all(): array
    {
        $core = $this->services->core;
        $service = $this->services->settings->service();

        return [
            SendSmsOtp::class => $this->sendOtp(),
            SignInWithSmsOtp::class => $this->signIn(),
            ChangePhone::class => new ChangePhone($this->sender, new SqlCounter($core->transaction)),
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
        return new SendSmsOtp($this->sender, $this->accounts);
    }

    public function signIn(): SignInWithSmsOtp
    {
        return new SignInWithSmsOtp($this->services->otpSignIn(SignInWithSmsOtp::class, $this->accounts));
    }

    private function change(): PhoneChange
    {
        return new PhoneChange($this->phones, $this->countries);
    }
}
