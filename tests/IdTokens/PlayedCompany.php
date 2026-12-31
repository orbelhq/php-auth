<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Firebase\JWT\JWT;
use OpenSSLAsymmetricKey;
use Orbel\Http\Client\Http;
use RuntimeException;

/** Google or Apple, that signs what a test wants. */
final readonly class PlayedCompany
{
    public const string REFRESH_TOKEN = 'the-refresh-token-of-ada';

    private OpenSSLAsymmetricKey $key;

    public function __construct(public string $keyName = 'key-1')
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $this->key = $key === false ? throw new RuntimeException('OpenSSL made no key.') : $key;
    }

    /** From now on, every call receives the keys, and a token when it asks Apple for one. */
    public function answer(int $status = 200): void
    {
        Http::fake($status, ['keys' => [$this->published()], 'refresh_token' => self::REFRESH_TOKEN]);
    }

    /** @param array<string, mixed> $claims */
    public function sign(array $claims): string
    {
        return JWT::encode($claims, $this->key, 'RS256', $this->keyName);
    }

    /** @return string the key as anybody can read it */
    public function publicKey(): string
    {
        $details = openssl_pkey_get_details($this->key);

        return is_array($details) && is_string($details['key'] ?? null) ? $details['key'] : '';
    }

    /** @return array<string, string> */
    private function published(): array
    {
        $details = openssl_pkey_get_details($this->key);
        $numbers = is_array($details) && is_array($details['rsa'] ?? null) ? $details['rsa'] : [];
        $letters = static fn(mixed $number): string => JWT::urlsafeB64Encode(is_string($number) ? $number : '');

        return [
            'kid' => $this->keyName,
            'kty' => 'RSA',
            'alg' => 'RS256',
            'use' => 'sig',
            'n' => $letters($numbers['n'] ?? ''),
            'e' => $letters($numbers['e'] ?? ''),
        ];
    }
}
