<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use DateTimeImmutable;
use DomainException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use SensitiveParameter;
use UnexpectedValueException;

/**
 * Says who a token names, once everything in it is right (J49).
 *
 * @link https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation
 * @internal
 */
final readonly class IdTokenVerifier
{
    /** The clocks of two companies are never exactly the same. */
    private const int SECONDS_BETWEEN_TWO_CLOCKS = 60;

    public function __construct(private ClientIds $clientIds, private ProviderKeys $keys) {}

    public function check(#[SensitiveParameter] string $token, DateTimeImmutable $now): Identity
    {
        $provider = $this->providerOf($token);
        $claims = self::decode($token, $this->keyOf($provider, $token, $now));
        $clientId = $claims->text('aud');

        if (!$this->clientIds->has($provider, $clientId)) {
            throw new IdTokenRefused('This token is for another application.');
        }

        if (!$claims->has('exp')) {
            throw new IdTokenRefused('This token never ends.');
        }

        $email = self::emailIn($claims, $provider);

        return new Identity($provider, $claims->text('sub'), $clientId, $email, $claims->text('nonce'));
    }

    /** The token only says which key to try: this key then proves it. */
    private function providerOf(#[SensitiveParameter] string $token): IdentityProvider
    {
        $issuer = Claims::unchecked(explode('.', $token)[1] ?? '')->text('iss');
        $provider = IdentityProvider::ofIssuer($issuer);

        return $provider !== null && $this->clientIds->isUsed($provider)
            ? $provider
            : throw new IdTokenRefused('This project knows no such issuer.');
    }

    private function keyOf(
        IdentityProvider $provider,
        #[SensitiveParameter]
        string $token,
        DateTimeImmutable $now,
    ): Key {
        $name = Claims::unchecked(explode('.', $token)[0])->text('kid');

        return $this->keys->find($provider, $name, $now) ?? throw new IdTokenRefused('Nobody published this key.');
    }

    private static function decode(#[SensitiveParameter] string $token, Key $key): Claims
    {
        $before = JWT::$leeway;
        JWT::$leeway = self::SECONDS_BETWEEN_TWO_CLOCKS;

        try {
            return new Claims(JWT::decode($token, $key));
        } catch (DomainException|InvalidArgumentException|UnexpectedValueException $error) {
            throw new IdTokenRefused('The library refused this token.', previous: $error);
        } finally {
            JWT::$leeway = $before;
        }
    }

    private static function emailIn(Claims $claims, IdentityProvider $provider): ?string
    {
        $email = mb_strtolower($claims->textOrNone('email'));
        $isProved = $claims->isTrue('email_verified')
            && $provider->holdsMailbox($email, mb_strtolower($claims->textOrNone('hd')));

        return $isProved ? $email : null;
    }
}
