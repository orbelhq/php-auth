<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Validation\Length;

/** @internal */
final class SignInWithIdTokenInput
{
    #[Length(1, 10_000)]
    public string $idToken;

    /** Only Apple gives one, and it serves once. */
    #[Length(0, 1_000)]
    public string $authorizationCode = '';

    #[Length(0, 100)]
    public string $deviceName = '';
}
