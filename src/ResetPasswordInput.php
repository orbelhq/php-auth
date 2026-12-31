<?php

declare(strict_types=1);

namespace Orbel\SignIn;

/** @internal */
final class ResetPasswordInput
{
    public string $id;

    public string $code;

    public string $newPassword;
}
