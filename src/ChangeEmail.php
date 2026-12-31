<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Application\Caller;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\OtpSender;
use Orbel\SignIn\Otps\OtpSent;

/** Sends to the new email the code that `ConfirmEmail` asks. */
final readonly class ChangeEmail
{
    /** @internal */
    public function __construct(private OtpSender $sender, private UserProvider $users) {}

    public function run(Caller $caller, ChangeEmailInput $input): OtpSent
    {
        return $this->sender->send($caller, $input->email, function () use ($caller, $input): OtpRequest {
            $this->refuseInvalid($input->email);

            return new OtpRequest(OtpPurpose::NewEmail, $caller->id, $input->email);
        });
    }

    /** By the rule of the project. That somebody has it already is only said once the code comes back (J26). */
    private function refuseInvalid(string $email): void
    {
        $this->users->findByEmail($email);
    }
}
