<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Application\Caller;

/** @internal */
final readonly class CreatePasskeyChallenge
{
    public function __construct(private PasskeyRequests $requests) {}

    public function run(Caller $caller): PasskeyChallenge
    {
        return $this->requests->toSignIn($caller->now);
    }
}
