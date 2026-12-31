<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Application\Caller;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\OtpSender;
use Orbel\SignIn\Otps\OtpSent;

/** Sends the code that `ResetPassword` asks. */
final readonly class ForgotPassword
{
    /** @internal */
    public function __construct(private OtpSender $sender, private UserProvider $users) {}

    public function run(Caller $caller, ForgotPasswordInput $input): OtpSent
    {
        return $this->sender->send($caller, $input->email, fn(): OtpRequest => new OtpRequest(
            OtpPurpose::NewPassword,
            $this->users->findByEmail($input->email) ?? '',
        ));
    }
}
