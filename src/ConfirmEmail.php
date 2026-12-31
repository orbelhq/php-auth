<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Application\Caller;
use Orbel\SignIn\Emails\EmailChange;
use Orbel\SignIn\Otps\OtpCheck;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\ReceivedCode;
use SensitiveParameter;

/** Changes the email of a user who read the code of `ChangeEmail`, and tells the old one. */
final readonly class ConfirmEmail
{
    /** @internal */
    public function __construct(private OtpCheck $check, private EmailChange $change) {}

    public function run(Caller $caller, #[SensitiveParameter] ConfirmEmailInput $input): void
    {
        $received = new ReceivedCode(OtpPurpose::NewEmail, $input->id, $input->code);
        $request = $this->check->check($caller, $received);

        if ($request->userId !== $caller->id) {
            throw AuthProblem::wrongCode();
        }

        $this->change->run($caller, $input->id, $request->contact);
    }
}
