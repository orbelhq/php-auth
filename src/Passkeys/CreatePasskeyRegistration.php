<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Application\Caller;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Phones\Phones;

/** @internal */
final readonly class CreatePasskeyRegistration
{
    public function __construct(
        private PasskeyRequests $requests,
        private Passkeys $passkeys,
        private UserProvider $users,
        private ?Phones $phones,
    ) {}

    public function run(Caller $caller): PasskeyChallenge
    {
        $this->passkeys->checkRoom($caller->id);
        $name = $this->users->getEmail($caller->id) ?? $this->phones?->findOf($caller->id) ?? $caller->id;
        $owner = new PasskeyOwner($caller->id, $name);

        return $this->requests->toAdd($owner, $this->passkeys->recordsOf($caller->id), $caller->now);
    }
}
