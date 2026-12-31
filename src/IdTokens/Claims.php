<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use stdClass;

/**
 * What a token says. Nothing in it is true before its signature is checked.
 *
 * @internal
 */
final readonly class Claims
{
    /** The longest text that a column keeps. */
    private const int LONGEST = 255;

    public function __construct(private stdClass $given) {}

    /** @param string $part of a token, that nobody checked yet */
    public static function unchecked(string $part): self
    {
        $given = json_decode((string) base64_decode(strtr($part, '-_', '+/'), true));

        return new self($given instanceof stdClass ? $given : new stdClass());
    }

    public function text(string $name): string
    {
        $value = $this->given->{$name} ?? null;

        return is_string($value) && $value !== '' && strlen($value) <= self::LONGEST
            ? $value
            : throw new IdTokenRefused("The token has no right {$name}.");
    }

    public function textOrNone(string $name): string
    {
        return isset($this->given->{$name}) ? $this->text($name) : '';
    }

    public function has(string $name): bool
    {
        return isset($this->given->{$name});
    }

    /** Apple can write `true` as a text. */
    public function isTrue(string $name): bool
    {
        return in_array($this->given->{$name} ?? null, [true, 'true'], true);
    }
}
