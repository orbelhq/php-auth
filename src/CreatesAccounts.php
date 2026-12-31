<?php

declare(strict_types=1);

namespace Orbel\SignIn;

/**
 * The lines that let somebody without an account in.
 *
 * @internal
 */
trait CreatesAccounts
{
    private bool $createsAccounts = false;

    /** The first right proof of somebody who has no account creates it, with the `UserCreator` of the project. */
    public function createsAccount(): self
    {
        $this->createsAccounts = true;

        return $this;
    }

    private function creatorOf(AuthServices $services): ?UserCreator
    {
        return $this->createsAccounts ? $services->userCreator() : null;
    }
}
