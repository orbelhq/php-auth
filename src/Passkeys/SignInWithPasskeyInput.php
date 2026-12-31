<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Validation\Length;

/** @internal */
final class SignInWithPasskeyInput
{
    public PasskeyChallengeId $id;

    #[Length(1, 20_000)]
    public string $credential;

    #[Length(0, 100)]
    public string $deviceName = '';
}
