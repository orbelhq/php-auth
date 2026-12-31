<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\SignIn\Otps\ContactChange;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\ReceivedCode;
use SensitiveParameter;

/**
 * Changes the phone of a user who read the code of `ChangePhone`, and tells the old one.
 *
 * @internal
 */
final readonly class ConfirmPhone
{
    public function __construct(private ContactChange $change, private PhoneChange $phones) {}

    public function run(Caller $caller, #[SensitiveParameter] ConfirmPhoneInput $input): void
    {
        $received = new ReceivedCode(OtpPurpose::NewPhone, $input->id, $input->code);
        $this->change->run(
            $caller,
            $received,
            fn(string $phone): ?OtpRequest => $this->phones->replace($caller, $phone),
        );
    }
}
