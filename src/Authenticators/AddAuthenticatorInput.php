<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

/** @internal */
final class AddAuthenticatorInput
{
    public string $mfaToken;

    public string $enrollmentCode = '';
}
