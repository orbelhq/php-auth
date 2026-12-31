<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps\Events;

/**
 * The row of `otps` holds the old phone, not the event (V5).
 *
 * @internal
 */
final readonly class PhoneReplaced
{
    public function __construct(public string $otpId) {}
}
