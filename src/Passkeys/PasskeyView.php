<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use DateTimeImmutable;
use Orbel\Application\View;

/** One passkey of the user, without its key. */
final readonly class PasskeyView extends View
{
    /** @internal */
    public function __construct(
        public PasskeyId $id,
        public string $name,
        public DateTimeImmutable $createdAt,
        public ?DateTimeImmutable $lastUsedAt,
    ) {}
}
