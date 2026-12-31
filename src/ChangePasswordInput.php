<?php

declare(strict_types=1);

namespace Orbel\SignIn;

/** @internal */
final class ChangePasswordInput
{
    public string $newPassword;

    /** The header, which says how the session was opened. */
    public string $authorization;
}
