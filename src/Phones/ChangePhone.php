<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\OtpSent;

/**
 * Sends to the new phone the code that `ConfirmPhone` asks.
 *
 * @internal
 */
final readonly class ChangePhone
{
    public function __construct(private SmsOtpSender $sender) {}

    /** That somebody has it already is only said once the code comes back (J26). */
    public function run(Caller $caller, ChangePhoneInput $input): OtpSent
    {
        return $this->sender->send($caller, $input->phone, static fn(string $phone): OtpRequest => new OtpRequest(
            OtpPurpose::NewPhone,
            $caller->id,
            $phone,
        ));
    }
}
