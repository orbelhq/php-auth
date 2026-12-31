<?php

declare(strict_types=1);

namespace Orbel\SignIn;

/** The other ways to sign in, one on each line of `EntryPoints/SignInMethods.php`. */
final class SignInMethod
{
    /** A code that arrives by email. */
    public static function emailOtp(): void
    {
        SignInMethods::add('emailOtp');
    }
}
