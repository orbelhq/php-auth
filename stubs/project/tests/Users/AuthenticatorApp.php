<?php

declare(strict_types=1);

namespace App\Tests\Users;

use LogicException;

/** The application on the phone of a user, which shows the codes of the MFA (RFC 6238). */
final class AuthenticatorApp
{
    private const string BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /** The API only says when this time ends (J31). */
    private const string TIME_TO_GIVE_THE_CODE = '10 minutes';

    private int $codes = 0;

    /** @param array<mixed> $added what the API answers when the application is added */
    public function __construct(private readonly array $added) {}

    /**
     * A code serves once in 30 seconds, so the next ones are recovery codes.
     *
     * @param array<mixed> $step what the API answers to a right password
     */
    public function nextCode(array $step): string
    {
        $place = $this->codes++;

        if ($place === 0) {
            $end = self::text($step['expiresAt'] ?? null);

            return $this->codeAt((int) strtotime("{$end} -" . self::TIME_TO_GIVE_THE_CODE));
        }

        $recoveryCodes = $this->added['recoveryCodes'] ?? null;

        return self::text(is_array($recoveryCodes) ? $recoveryCodes[$place - 1] ?? null : null);
    }

    private function codeAt(int $second): string
    {
        $hash = hash_hmac('sha1', pack('J', intdiv($second, 30)), $this->key());
        $number = (int) hexdec(substr($hash, (int) hexdec($hash[39]) * 2, 8)) & 0x7FFFFFFF;

        return sprintf('%06d', $number % 1_000_000);
    }

    private function key(): string
    {
        $five = static fn(string $letter): string => sprintf('%05b', (int) strpos(self::BASE32, $letter));
        $bits = implode('', array_map($five, str_split(self::text($this->added['secret'] ?? null))));

        return implode('', array_map(static fn(string $byte): string => chr((int) bindec($byte)), str_split($bits, 8)));
    }

    private static function text(mixed $value): string
    {
        return is_string($value) ? $value : throw new LogicException('The API gave no code, or all of them served.');
    }
}
