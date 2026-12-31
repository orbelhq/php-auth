<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use InvalidArgumentException;
use Orbel\Security\Encrypter;
use SensitiveParameter;

/**
 * The new value of `AUTH_KEY`, then the old one while it changes (J44).
 *
 * @internal
 */
final readonly class AuthKeys
{
    private const int SHORTEST = 32;

    /** @param non-empty-list<string> $values */
    private function __construct(#[SensitiveParameter] private array $values) {}

    public static function of(#[SensitiveParameter] string $setting): self
    {
        if (preg_match('/\s/', $setting) === 1) {
            throw new InvalidArgumentException('AUTH_KEY holds a space. Write its two values as: new,old (J44).');
        }

        $values = explode(',', $setting);

        if (min(array_map(strlen(...), $values)) < self::SHORTEST) {
            throw new InvalidArgumentException(
                'AUTH_KEY is missing, or has less than ' . self::SHORTEST . ' characters. Give the ones of: '
                . 'openssl rand -base64 32. To change it, write the new one, a comma, then the old one (J22, J44).',
            );
        }

        return new self($values);
    }

    /** @return non-empty-list<string> one for each value, the one of the new value first */
    public function sign(string $text): array
    {
        return array_map(static fn(string $key): string => hash_hmac('sha256', $text, $key), $this->values);
    }

    /** @param string $use what it hides, so that the keys of two uses are different */
    public function secretsFor(string $use): Secrets
    {
        return new Secrets(array_map(static fn(string $key): Encrypter => new Encrypter($key, $use), $this->values));
    }
}
