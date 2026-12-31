<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use LogicException;

/**
 * A library that only one line of `SignInMethods.php` needs: a project without this line does not install it (J20).
 *
 * @internal
 */
final class RequiredLibrary
{
    /** @param string $class one that this library holds */
    public static function check(string $class, string $library, string $line): void
    {
        if (!class_exists($class)) {
            throw new LogicException("{$line} needs a library. Run: composer require {$library} (J22).");
        }
    }
}
