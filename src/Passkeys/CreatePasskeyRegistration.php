<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Application\Caller;
use Orbel\Security\UserProvider;

/** @internal */
final readonly class CreatePasskeyRegistration
{
    public function __construct(
        private PasskeyRequests $requests,
        private Passkeys $passkeys,
        private UserProvider $users,
    ) {}

    public function run(Caller $caller): PasskeyChallenge
    {
        $this->passkeys->checkRoom($caller->id);
        $owner = new PasskeyOwner($caller->id, $this->users->getEmail($caller->id) ?? $caller->id);

        return $this->requests->toAdd($owner, $this->passkeys->recordsOf($caller->id), $caller->now);
    }
}
