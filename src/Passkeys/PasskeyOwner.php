<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

/**
 * The user who adds a passkey, with the name that the device will show.
 *
 * @internal
 */
final readonly class PasskeyOwner
{
    public function __construct(public string $userId, public string $name) {}
}
