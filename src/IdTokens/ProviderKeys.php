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
    private const int MINUTES_KEPT = 60;

    private const int SECONDS_OF_A_MINUTE = 60;

    private const int MOST_SECONDS_OF_WAITING = 3;

    private const int NANOSECONDS_OF_A_SECOND = 1_000_000_000;

    private const int MICROSECONDS_BETWEEN_TWO_LOOKS = 20_000;

    /** An unknown key is maybe a new one. */
    public function find(IdentityProvider $provider, string $name, DateTimeImmutable $now): ?Key
    {
        $minute = intdiv($now->getTimestamp(), self::SECONDS_OF_A_MINUTE);

        return self::known($provider, $minute)?->find($name) ?? self::ofThisMinute($provider, $minute)->find($name);
    }

    /** Only one request reads them in a minute, whatever the company answers: a stranger can invent names (J49). */
    private static function ofThisMinute(IdentityProvider $provider, int $minute): PublishedKeys
    {
        $turn = self::entry($provider, "turn:{$minute}");

        if (!apcu_enabled() || apcu_add($turn, true, 2 * self::SECONDS_OF_A_MINUTE)) {
            return self::read($provider, $minute);
        }

        if (self::known($provider, $minute) === null) {
            self::waitForTheOneThatReads($provider, $minute);
        }

        $known = self::known($provider, $minute);

        return $known !== null && $known->minute >= $minute
            ? $known
            : throw new ServiceUnavailable("Nobody could read the keys of {$provider->value} in this minute.");
    }

    private static function read(IdentityProvider $provider, int $minute): PublishedKeys
    {
        try {
            $keys = PublishedKeys::of(Http::get($provider->keysAddress())->json(), $minute);
            self::keep($provider, $keys);

            return $keys;
        } catch (ServiceFailed $error) {
            throw new ServiceUnavailable("Nobody can read the keys of {$provider->value}.", $error->response);
        } finally {
            apcu_store(self::entry($provider, "end:{$minute}"), true, 2 * self::SECONDS_OF_A_MINUTE);
        }
    }

    /** A slow answer never replaces the one of a later minute. */
    private static function keep(IdentityProvider $provider, PublishedKeys $keys): void
    {
        $known = self::known($provider, $keys->minute);

        if ($known === null || $known->minute < $keys->minute) {
            apcu_store(self::entry($provider, 'keys'), $keys, self::MINUTES_KEPT * self::SECONDS_OF_A_MINUTE);
        }
    }

    /** Those who come after a wait that was too long do not wait: a silent service would keep every thread. */
    private static function waitForTheOneThatReads(IdentityProvider $provider, int $minute): void
    {
        $end = hrtime(true) + self::MOST_SECONDS_OF_WAITING * self::NANOSECONDS_OF_A_SECOND;

        while (!apcu_exists(self::entry($provider, "end:{$minute}")) && hrtime(true) < $end) {
            usleep(self::MICROSECONDS_BETWEEN_TWO_LOOKS);
        }

        apcu_store(self::entry($provider, "end:{$minute}"), true, 2 * self::SECONDS_OF_A_MINUTE);
    }

    private static function known(IdentityProvider $provider, int $minute): ?PublishedKeys
    {
        $known = apcu_fetch(self::entry($provider, 'keys'));

        return $known instanceof PublishedKeys && $minute - $known->minute < self::MINUTES_KEPT ? $known : null;
    }

    private static function entry(IdentityProvider $provider, string $name): string
    {
        return "auth:{$name}:{$provider->value}";
    }
}
