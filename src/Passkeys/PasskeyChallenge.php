<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use DateTimeImmutable;
use Orbel\Application\View;

/** What a passkey signs, once. */
final readonly class PasskeyChallenge extends View
{
    /**
     * @internal
     * @param string $options JSON, which the browser or Android reads as it is
     */
    public function __construct(
        public PasskeyChallengeId $id,
        public string $options,
        public DateTimeImmutable $expiresAt,
    ) {}
}
