<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps\Events;

/**
 * It holds neither the phone nor the code (J25).
 *
 * @internal
 */
final readonly class SmsOtpRequested
{
    public function __construct(public string $otpId) {}
}
