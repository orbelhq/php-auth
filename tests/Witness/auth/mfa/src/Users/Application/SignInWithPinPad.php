<?php

declare(strict_types=1);

namespace Members\Users\Application;

use Orbel\Application\Caller;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\Security\Sessions;
use Orbel\Security\SessionStart;

final readonly class SignInWithPinPad
{
    public function __construct(private Sessions $sessions) {}

    public function run(Caller $caller, KnownUserInput $input): NewSession|NextStep
    {
        return $this->sessions->start($caller, new SessionStart($input->userId));
    }
}
