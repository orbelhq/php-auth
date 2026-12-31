<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;

/** @internal */
final readonly class SendEmailOtp
{
    public function __construct(private OtpSender $sender, private OtpAccounts $accounts) {}

    public function run(Caller $caller, SendEmailOtpInput $input): OtpSent
    {
        return $this->sender->send(
            $caller,
            $input->email,
            fn(): OtpRequest => $this->accounts->requestFor($input->email),
        );
    }
}
