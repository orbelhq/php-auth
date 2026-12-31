<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use SensitiveParameter;

/**
 * The codes of an authenticator application: 6 digits that change every 30 seconds (RFC 6238).
 *
 * @internal
 */
final class Totp
{
    private const int BYTES_OF_A_SECRET = 20;

    private const int SECONDS_OF_A_STEP = 30;

    private const int DIGITS = 6;

    private const string BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public static function newSecret(): string
    {
        return random_bytes(self::BYTES_OF_A_SECRET);
    }

    /** @return string in base 32, as an application receives it */
    public static function text(#[SensitiveParameter] string $secret): string
    {
        $byte = static fn(string $one): string => sprintf('%08b', ord($one));
        $bits = implode('', array_map($byte, str_split($secret)));
        $letter = static fn(string $five): string => self::BASE32[(int) bindec($five)];

        return implode('', array_map($letter, str_split($bits, 5)));
    }

    /** The application shows the service and the account above the code. */
    public static function uri(#[SensitiveParameter] string $secret, string $service, string $account): string
    {
        $issuer = rawurlencode($service);

        return "otpauth://totp/{$issuer}:" . rawurlencode($account) . '?secret=' . self::text($secret)
            . "&issuer={$issuer}";
    }

    /** @return ?int the step of this code, null when it is wrong. A phone can be 30 seconds late or early */
    public static function step(
        #[SensitiveParameter]
        string $secret,
        #[SensitiveParameter]
        string $code,
        int $now,
    ): ?int {
        $step = intdiv($now, self::SECONDS_OF_A_STEP);
        $isRight = static fn(int $near): bool => hash_equals(self::code($secret, $near), $code);

        return array_find([$step, $step - 1, $step + 1], $isRight);
    }

    /** RFC 4226, section 5.3: the last half byte says which 31 bits make the code. */
    private static function code(#[SensitiveParameter] string $secret, int $step): string
    {
        $hash = hash_hmac('sha1', pack('J', $step), $secret, true);
        $bits = substr($hash, ord($hash[19]) & 0x0F, 4);
        $number = (int) hexdec(bin2hex($bits)) & 0x7FFFFFFF;

        return substr(str_pad((string) $number, self::DIGITS, '0', STR_PAD_LEFT), -self::DIGITS);
    }
}
