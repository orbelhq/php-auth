<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use InvalidArgumentException;
use Orbel\Security\Encrypter;
use SensitiveParameter;

/**
 * The values of `AUTH_KEY`, two of them while it changes: the first one encrypts, and both decrypt (J44).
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
            throw new InvalidArgumentException('AUTH_KEY holds a space. Write only a comma between its values (J44).');
        }

        $values = explode(',', $setting);

        if (min(array_map(strlen(...), $values)) < self::SHORTEST) {
            throw new InvalidArgumentException(
                'AUTH_KEY is missing, or has less than ' . self::SHORTEST . ' characters. Give the ones of: '
                . 'openssl rand -base64 32. To change it, write the old one, a comma, then the new one (J22, J44).',
            );
        }

        return new self($values);
    }

    /** @return non-empty-list<string> one for each value, in the same order */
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
