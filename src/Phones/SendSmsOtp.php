<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\SignIn\Otps\OtpAccounts;
use Orbel\SignIn\Otps\OtpSent;

/** @internal */
final readonly class SendSmsOtp
{
    public function __construct(private SmsOtpSender $sender, private OtpAccounts $accounts) {}

    public function run(Caller $caller, SendSmsOtpInput $input): OtpSent
    {
        return $this->sender->send($caller, $input->phone, $this->accounts->requestFor(...));
    }
}
