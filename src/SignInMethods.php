<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use LogicException;
use Orbel\Package\DeclaredFile;

/**
 * What a project writes in its file `SignInMethods.php`.
 *
 * @internal
 */
final class SignInMethods
{
    /** `SignInMethod::emailOtp()` is a whole instruction, so it finds here the file that is open. */
    private static ?self $open = null;

    /** @var array<string, true> by name */
    private array $names = [];

    public static function in(?DeclaredFile $file): self
    {
        $reading = new self();
        self::$open = $reading;

        try {
            $file?->run();
        } finally {
            self::$open = null;
        }

        return $reading;
    }

    public static function add(string $name): void
    {
        $file = self::$open ?? throw new LogicException(
            "SignInMethod::{$name}() is written in src/<Domain>/EntryPoints/SignInMethods.php (J20).",
        );

        if (isset($file->names[$name])) {
            throw new LogicException("SignInMethods.php holds SignInMethod::{$name}() twice. Delete one (J22).");
        }

        $file->names[$name] = true;
    }

    public function has(string $name): bool
    {
        return isset($this->names[$name]);
    }
}
