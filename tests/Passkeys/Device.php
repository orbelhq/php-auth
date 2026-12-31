<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use OpenSSLAsymmetricKey;
use RuntimeException;

/** A device that holds one passkey, as the standard Web Authentication describes it. */
final class Device
{
    private const int SIZE_OF_A_NUMBER = 32;

    public string $userHandle = '';

    private OpenSSLAsymmetricKey $key;

    public function __construct(public string $id = '')
    {
        $this->id = $id === '' ? random_bytes(32) : $id;
        $key = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        $this->key = $key === false ? throw new RuntimeException('OpenSSL made no key.') : $key;
    }

    /** @return string what `JSON.stringify(credential)` gives for a new passkey */
    public function create(Ceremony $ceremony): string
    {
        $this->userHandle = $ceremony->userHandle;
        $added = str_repeat("\0", 16) . pack('n', strlen($this->id)) . $this->id . $this->publicKey();

        return $this->credential([
            'clientDataJSON' => self::text($ceremony->client()),
            'attestationObject' => self::text($this->attestation($ceremony, $ceremony->authenticatorData($added))),
            'transports' => ['internal'],
        ]);
    }

    /** @return string what `JSON.stringify(credential)` gives for a sign in */
    public function sign(Ceremony $ceremony): string
    {
        $data = $ceremony->authenticatorData();

        return $this->credential([
            'clientDataJSON' => self::text($ceremony->client()),
            'authenticatorData' => self::text($data),
            'signature' => self::text($this->signature($ceremony, $data)),
            'userHandle' => $this->userHandle,
        ]);
    }

    /** @param array<string, list<string>|string> $response */
    private function credential(array $response): string
    {
        $id = self::text($this->id);

        return json_encode(
            ['id' => $id, 'rawId' => $id, 'type' => 'public-key', 'response' => $response],
            JSON_THROW_ON_ERROR,
        );
    }

    /** In CBOR, `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`: a key of the curve P-256 for ES256 (RFC 9053). */
    private function publicKey(): string
    {
        $details = openssl_pkey_get_details($this->key);
        $point = is_array($details) && is_array($details['ec'] ?? null) ? $details['ec'] : [];

        return "\xA5\x01\x02\x03\x26\x20\x01\x21\x58\x20" . self::number($point['x'] ?? '')
            . "\x22\x58\x20" . self::number($point['y'] ?? '');
    }

    private static function number(mixed $bytes): string
    {
        return str_pad(is_string($bytes) ? $bytes : '', self::SIZE_OF_A_NUMBER, "\0", STR_PAD_LEFT);
    }

    /** In CBOR, `{"fmt": "none", "attStmt": {}, …}`, or `{"fmt": "packed", "attStmt": {"alg": -7, "sig": …}, …}`. */
    private function attestation(Ceremony $ceremony, string $data): string
    {
        $end = "\x68authData\x59" . pack('n', strlen($data)) . $data;

        if (!$ceremony->isSelfAttested) {
            return "\xA3\x63fmt\x64none\x67attStmt\xA0{$end}";
        }

        $signature = $this->signature($ceremony, $data);
        $statement = "\xA2\x63alg\x26\x63sig\x58" . pack('C', strlen($signature)) . $signature;

        return "\xA3\x63fmt\x66packed\x67attStmt{$statement}{$end}";
    }

    private function signature(Ceremony $ceremony, string $data): string
    {
        openssl_sign($data . hash('sha256', $ceremony->client(), true), $signature, $this->key, OPENSSL_ALGO_SHA256);

        return is_string($signature) ? $signature : '';
    }

    private static function text(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
