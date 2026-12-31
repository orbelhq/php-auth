<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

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

    /**
     * @param array<array<string>> $keys
     * @param int $minute when they were read, since 1970
     */
    private function __construct(private array $keys, public int $minute) {}

    /** @param array<mixed> $answer */
    public static function of(array $answer, int $minute): self
    {
        $given = is_array($answer['keys'] ?? null) ? $answer['keys'] : [];
        $texts = array_map(
            static fn(mixed $key): array => is_array($key) ? array_filter($key, is_string(...)) : [],
            $given,
        );
        $keys = array_filter($texts, self::canSign(...));

        return $keys === []
            ? throw new ServiceFailed('This company published no key.')
            : new self($keys, $minute);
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

    /** @param array<string> $key */
    private static function canSign(array $key): bool
    {
        return ($key['kty'] ?? null) === 'RSA'
            && ($key['alg'] ?? self::ALGORITHM) === self::ALGORITHM;
    }
}
