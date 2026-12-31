<?php

declare(strict_types=1);

namespace Orbel\SignIn;

/** Creates the user who signs in for the first time. Only `->createsAccount()` asks for it. */
interface UserCreator
{
    /**
     * @param ?string $email already proved, null when the user came with a phone
     * @return string the identifier of the new user, who has no password yet
     */
    public function create(?string $email): string;
}
