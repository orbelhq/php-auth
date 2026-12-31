<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use DateTimeImmutable;
use Orbel\Application\View;

/** An account of Google or Apple that opens the one of the user. */
final readonly class AccountLinkView extends View
{
    /** @internal */
    public function __construct(
        public AccountLinkId $id,
        public string $provider,
        public DateTimeImmutable $createdAt,
    ) {}
}
