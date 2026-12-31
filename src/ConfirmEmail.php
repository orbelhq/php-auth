<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Application\Caller;
use Orbel\SignIn\Emails\EmailChange;
use Orbel\SignIn\Otps\ContactChange;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\ReceivedCode;
use SensitiveParameter;

/** Changes the email of a user who read the code of `ChangeEmail`, and tells the old one. */
final readonly class ConfirmEmail
{
    /** @internal */
    public function __construct(private ContactChange $change, private EmailChange $emails) {}

    public function run(Caller $caller, #[SensitiveParameter] ConfirmEmailInput $input): void
    {
        $received = new ReceivedCode(OtpPurpose::NewEmail, $input->id, $input->code);
        $this->change->run(
            $caller,
            $received,
            fn(string $email): ?OtpRequest => $this->emails->replace($caller, $email),
        );
    }
}
