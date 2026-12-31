<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use DateTimeImmutable;
use DomainException;
use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use InvalidArgumentException;
use Orbel\Http\Client\ServiceFailed;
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

    /** @param array<array<mixed>> $keys */
    private function __construct(private array $keys, private int $readAt) {}

    /** @param array<mixed> $answer */
    public static function of(array $answer, DateTimeImmutable $now): self
    {
        $given = is_array($answer['keys'] ?? null) ? $answer['keys'] : [];
        $keys = array_filter($given, self::canSign(...));

        return $keys === []
            ? throw new ServiceFailed('This company published no key.')
            : new self($keys, $now->getTimestamp());
    }

    /** @return int how many seconds ago they were read */
    public function age(DateTimeImmutable $now): int
    {
        return $now->getTimestamp() - $this->readAt;
    }

    public function find(string $name): ?Key
    {
        $key = array_find($this->keys, static fn(array $key): bool => ($key['kid'] ?? null) === $name);

        try {
            return $key === null ? null : JWK::parseKey($key, self::ALGORITHM);
        } catch (DomainException|InvalidArgumentException|UnexpectedValueException) {
            return null;
        }
    }

    /** @phpstan-assert-if-true array<mixed> $key */
    private static function canSign(mixed $key): bool
    {
        return is_array($key)
            && ($key['kty'] ?? null) === 'RSA'
            && ($key['alg'] ?? self::ALGORITHM) === self::ALGORITHM;
    }
}
