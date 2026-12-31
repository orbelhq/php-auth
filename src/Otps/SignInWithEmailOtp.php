<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use SensitiveParameter;

/** @internal */
final readonly class SignInWithEmailOtp
{
    public function __construct(private OtpSignIn $signIn) {}

    public function run(Caller $caller, #[SensitiveParameter] SignInWithOtpInput $input): NewSession|NextStep
    {
        return $this->signIn->run($caller, OtpPurpose::SignIn, $input);
    }
}
