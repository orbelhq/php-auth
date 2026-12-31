<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use RuntimeException;

/** What Apple gives to the developer of an application. */
final readonly class AppleAccount
{
    /** @var string the file `.p8` */
    public string $privateKey;

    private string $publicKey;

    public function __construct(string $curve = 'prime256v1')
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
        $details = $key === false ? false : openssl_pkey_get_details($key);

        if ($key === false || !openssl_pkey_export($key, $file) || !is_string($file) || $details === false) {
            throw new RuntimeException('OpenSSL made no key.');
        }

        $this->privateKey = $file;
        $this->publicKey = is_string($details['key'] ?? null) ? $details['key'] : '';
    }

    /**
     * @param array<string, string> $changes
     * @return array<string, string>
     */
    public function settings(array $changes = []): array
    {
        return $changes + [
            'APPLE_TEAM_ID' => 'TEAM123456',
            'APPLE_KEY_ID' => 'KEY1234567',
            'APPLE_PRIVATE_KEY' => $this->privateKey,
        ];
    }

    /** @return array<mixed> what this secret says, once Apple checked who signed it */
    public function read(string $secret): array
    {
        return (array) JWT::decode($secret, new Key($this->publicKey, 'ES256'));
    }
}
