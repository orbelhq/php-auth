<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;
use Orbel\Security\UserProvider;

/** @internal */
final readonly class SendEmailOtp
{
    public function __construct(private OtpSender $sender, private UserProvider $users) {}

    public function run(Caller $caller, SendEmailOtpInput $input): OtpSent
    {
        return $this->sender->send($caller, $input->email, fn(): OtpRequest => new OtpRequest(
            OtpPurpose::SignIn,
            $this->users->findByEmail($input->email) ?? '',
        ));
    }
}
