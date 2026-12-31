<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Http\Client\Http;
use Orbel\Http\Client\ServiceFailed;
use SensitiveParameter;

/**
 * @link https://developer.apple.com/documentation/signinwithapplerestapi/revoke-tokens
 * @internal
 */
final readonly class AppleApi
{
    private const string TOKEN = 'https://appleid.apple.com/auth/token';

    private const string REVOKE = 'https://appleid.apple.com/auth/revoke';

    public function __construct(private AppleKey $key) {}

    /** @return string the refresh token of this person, for this application */
    public function tokenFor(#[SensitiveParameter] string $code, string $clientId): string
    {
        $form = ['grant_type' => 'authorization_code', 'code' => $code];
        $answer = Http::withForm($form + $this->credentials($clientId))->post(self::TOKEN);
        $token = $answer->json()['refresh_token'] ?? null;

        return is_string($token) && $token !== '' ? $token : throw new ServiceFailed('Apple gave no token.');
    }

    public function revoke(#[SensitiveParameter] string $token, string $clientId): void
    {
        $form = ['token' => $token, 'token_type_hint' => 'refresh_token'];
        Http::withForm($form + $this->credentials($clientId))->post(self::REVOKE);
    }

    /** @return array<string, string> */
    private function credentials(string $clientId): array
    {
        return ['client_id' => $clientId, 'client_secret' => $this->key->secretFor($clientId)];
    }
}
