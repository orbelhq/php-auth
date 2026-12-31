<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps\Events;

/**
 * The row of `otps` holds the old email, not the event (V5).
 *
 * @internal
 */
final readonly class EmailReplaced
{
    public function __construct(public string $otpId) {}
}
