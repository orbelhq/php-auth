<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps\Events;

/**
 * It holds no code and no email: the event stays in the database for a while (V5).
 *
 * @internal
 */
final readonly class OtpRequested
{
    public function __construct(public string $otpId) {}
}
