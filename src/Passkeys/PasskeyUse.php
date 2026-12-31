<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

/**
 * A right signature, which counts one more use of the passkey.
 *
 * @internal
 */
final readonly class PasskeyUse
{
    public function __construct(public KeptPasskey $passkey, public string $newRecord) {}
}
