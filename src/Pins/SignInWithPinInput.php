<?php

declare(strict_types=1);

namespace Orbel\SignIn\Pins;

use Orbel\Validation\Length;

/** @internal */
final class SignInWithPinInput
{
    public string $deviceKey;

    public string $pin;

    #[Length(0, 100)]
    public string $deviceName = '';
}
