<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;

/** @internal */
final readonly class CreateNonce
{
    public function __construct(private Nonces $nonces) {}

    public function run(Caller $caller): NewNonce
    {
        return $this->nonces->add($caller->now);
    }
}
