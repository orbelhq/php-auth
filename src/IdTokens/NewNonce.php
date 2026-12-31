<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use DateTimeImmutable;
use Orbel\Application\View;
use SensitiveParameter;

/** An application gives it to the button of Google or of Apple. */
final readonly class NewNonce extends View
{
    /** @internal */
    public function __construct(
        public NonceId $id,
        #[SensitiveParameter]
        public string $nonce,
        public DateTimeImmutable $expiresAt,
    ) {}
}
