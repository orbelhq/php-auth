<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use DateTimeImmutable;
use DomainException;
use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use InvalidArgumentException;
use UnexpectedValueException;

/**
 * The keys of a company, as it published them at a moment.
 *
 * @link https://www.rfc-editor.org/rfc/rfc7517
 * @internal
 */
final readonly class PublishedKeys
{
    /** What Google and Apple sign with. A token never chooses it (J49). */
    private const string ALGORITHM = 'RS256';

    /** @param array<mixed> $keys */
    private function __construct(private array $keys, private int $readAt) {}

    /** @param array<mixed> $answer */
    public static function of(array $answer, DateTimeImmutable $now): self
    {
        return new self(is_array($answer['keys'] ?? null) ? $answer['keys'] : [], $now->getTimestamp());
    }

    /** @return int how many seconds ago they were read */
    public function age(DateTimeImmutable $now): int
    {
        return $now->getTimestamp() - $this->readAt;
    }

    public function find(string $name): ?Key
    {
        $key = array_find($this->keys, static fn(mixed $key): bool => self::isNamed($key, $name));

        try {
            return is_array($key) ? JWK::parseKey($key, self::ALGORITHM) : null;
        } catch (DomainException|InvalidArgumentException|UnexpectedValueException) {
            return null;
        }
    }

    private static function isNamed(mixed $key, string $name): bool
    {
        return is_array($key)
            && ($key['kid'] ?? null) === $name
            && ($key['kty'] ?? null) === 'RSA'
            && ($key['alg'] ?? self::ALGORITHM) === self::ALGORITHM;
    }
}
