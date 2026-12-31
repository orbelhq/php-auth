<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\OtpSent;

/** @internal */
final readonly class SendSmsOtp
{
    public function __construct(private SmsOtpSender $sender, private Phones $phones) {}

    public function run(Caller $caller, SendSmsOtpInput $input): OtpSent
    {
        return $this->sender->send($caller, $input->phone, fn(string $phone): OtpRequest => new OtpRequest(
            OtpPurpose::SignInBySms,
            $this->phones->findUser($phone),
        ));
    }
}
