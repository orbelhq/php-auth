<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Validation\Length;

/** @internal */
final class SignInWithEmailOtpInput
{
    public string $id;

    public string $code;

    #[Length(0, 100)]
    public string $deviceName = '';
}
