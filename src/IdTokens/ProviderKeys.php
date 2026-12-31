<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use DateTimeImmutable;
use Firebase\JWT\Key;
use Orbel\Http\Client\Http;
use Orbel\Http\Client\ServiceFailed;
use Orbel\Http\Client\ServiceUnavailable;

/**
 * The keys that Google and Apple publish, shared by the requests of this server.
 *
 * @internal
 */
final readonly class ProviderKeys
{
    private const int SECONDS_KEPT = 3_600;

    private const int SECONDS_BETWEEN_TWO_READS = 60;

    private const int MOST_SECONDS_OF_A_READ = 15;

    private const int MICROSECONDS_BETWEEN_TWO_LOOKS = 20_000;

    /** An unknown key is maybe a new one: it makes this server read them again, once a minute at most (J49). */
    public function find(IdentityProvider $provider, string $name, DateTimeImmutable $now): ?Key
    {
        $known = self::known($provider);

        return $known?->find($name) ?? (self::isRecent($known, $now) ? null : self::read($provider, $now)->find($name));
    }

    private static function read(IdentityProvider $provider, DateTimeImmutable $now): PublishedKeys
    {
        if (apcu_enabled() && !apcu_add(self::turnOf($provider), true, self::MOST_SECONDS_OF_A_READ)) {
            return self::waitForTheOneThatReads($provider, $now);
        }

        try {
            return self::recent($provider, $now) ?? self::readNow($provider, $now);
        } finally {
            apcu_delete(self::turnOf($provider));
        }
    }

    private static function readNow(IdentityProvider $provider, DateTimeImmutable $now): PublishedKeys
    {
        try {
            $keys = PublishedKeys::of(Http::get($provider->keysAddress())->json(), $now);
        } catch (ServiceFailed $error) {
            throw new ServiceUnavailable("Nobody can read the keys of {$provider->value}.", $error->response);
        }

        apcu_store(self::nameOf($provider), $keys, self::SECONDS_KEPT);

        return $keys;
    }

    private static function waitForTheOneThatReads(IdentityProvider $provider, DateTimeImmutable $now): PublishedKeys
    {
        while (apcu_exists(self::turnOf($provider))) {
            usleep(self::MICROSECONDS_BETWEEN_TWO_LOOKS);
        }

        return self::recent($provider, $now)
            ?? throw new ServiceUnavailable("Another request could not read the keys of {$provider->value}.");
    }

    private static function recent(IdentityProvider $provider, DateTimeImmutable $now): ?PublishedKeys
    {
        $known = self::known($provider);

        return self::isRecent($known, $now) ? $known : null;
    }

    private static function isRecent(?PublishedKeys $keys, DateTimeImmutable $now): bool
    {
        return $keys !== null && $keys->age($now) < self::SECONDS_BETWEEN_TWO_READS;
    }

    private static function known(IdentityProvider $provider): ?PublishedKeys
    {
        $known = apcu_fetch(self::nameOf($provider));

        return $known instanceof PublishedKeys ? $known : null;
    }

    private static function nameOf(IdentityProvider $provider): string
    {
        return "auth:keys:{$provider->value}";
    }

    private static function turnOf(IdentityProvider $provider): string
    {
        return "auth:reading-keys:{$provider->value}";
    }
}
