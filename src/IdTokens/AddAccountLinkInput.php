<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Validation\Length;

/** @internal */
final class AddAccountLinkInput
{
    #[Length(1, 10_000)]
    public string $idToken;
}
