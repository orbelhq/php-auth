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

    /** @var array<string, SignInWay> by the name of the line */
    private array $ways = [];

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

    public static function add(string $name, SignInWay $way): void
    {
        $file = self::$open ?? throw new LogicException(
            "SignInMethod::{$name}() is written in src/<Domain>/EntryPoints/SignInMethods.php (J20).",
        );

        if (isset($file->ways[$name])) {
            throw new LogicException("SignInMethods.php holds SignInMethod::{$name}() twice. Delete one (J22).");
        }

        $file->ways[$name] = $way;
    }

    /** @return list<SignInWay> */
    public function all(): array
    {
        return array_values($this->ways);
    }
}
