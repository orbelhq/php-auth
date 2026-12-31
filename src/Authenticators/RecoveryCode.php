<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use Orbel\Domain\ValueObject;
use SensitiveParameter;

/** @internal */
final readonly class RecoveryCode extends ValueObject
{
    private const int BYTES = 8;

    public function __construct(#[SensitiveParameter] public string $value) {}

    public static function random(): self
    {
        return new self(implode('-', str_split(bin2hex(random_bytes(self::BYTES)), 4)));
    }
}
