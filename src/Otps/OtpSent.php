<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use DateTimeImmutable;
use Orbel\Application\View;

/** It is the same when nobody has this email (J26). */
final readonly class OtpSent extends View
{
    /** @internal */
    public function __construct(public string $id, public DateTimeImmutable $expiresAt) {}
}
