<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\SignIn\AuthKeys;

/**
 * The key and the number of the request give the code, so a message that leaves again holds the same one (J25).
 *
 * @internal
 */
final readonly class OtpCodes
{
    private const int DIGITS = 8;

    /** As many as an integer can hold, so that each code is as likely as the others. */
    private const int HEXADECIMAL_DIGITS = 15;

    public function __construct(private AuthKeys $keys) {}

    public function codeOf(string $requestId): string
    {
        return $this->codesOf($requestId)[0];
    }

    public function isRight(ReceivedCode $received): bool
    {
        return array_any(
            $this->codesOf($received->requestId),
            static fn(string $code): bool => hash_equals($code, $received->digits),
        );
    }

    /** @return non-empty-list<string> one for each key: the old one still opens while it changes (J44) */
    private function codesOf(string $requestId): array
    {
        return array_map(self::digits(...), $this->keys->sign("otp {$requestId}"));
    }

    private static function digits(string $signature): string
    {
        $number = (int) hexdec(substr($signature, 0, self::HEXADECIMAL_DIGITS)) % 10 ** self::DIGITS;

        return str_pad((string) $number, self::DIGITS, '0', STR_PAD_LEFT);
    }
}
