<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpSignIn;
use Orbel\SignIn\Otps\SignInWithOtpInput;
use SensitiveParameter;

/** @internal */
final readonly class SignInWithSmsOtp
{
    public function __construct(private OtpSignIn $signIn) {}

    public function run(Caller $caller, #[SensitiveParameter] SignInWithOtpInput $input): NewSession|NextStep
    {
        return $this->signIn->run($caller, OtpPurpose::SignInBySms, $input);
    }
}
