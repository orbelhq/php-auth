<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Domain\Identifier;

/**
 * The hash of the nonce: nobody finds one with the other.
 *
 * @internal
 */
final readonly class NonceId extends Identifier {}
