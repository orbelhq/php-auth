<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

/**
 * A company that says who somebody is, with a signed token (OpenID Connect).
 *
 * @internal
 */
enum IdentityProvider: string
{
    case Google = 'google';
    case Apple = 'apple';

    private const array MAILBOXES_OF_APPLE = ['icloud.com', 'privaterelay.appleid.com'];

    public static function ofIssuer(string $issuer): ?self
    {
        return match ($issuer) {
            'https://accounts.google.com', 'accounts.google.com' => self::Google,
            'https://appleid.apple.com' => self::Apple,
            default => null,
        };
    }

    /** @return string where this company publishes the keys that check its tokens */
    public function keysAddress(): string
    {
        return match ($this) {
            self::Google => 'https://www.googleapis.com/oauth2/v3/certs',
            self::Apple => 'https://appleid.apple.com/auth/keys',
        };
    }

    public function clientIdsSetting(): string
    {
        return match ($this) {
            self::Google => 'GOOGLE_CLIENT_IDS',
            self::Apple => 'APPLE_CLIENT_IDS',
        };
    }

    /**
     * Any other mailbox can have changed hands since this company checked it (J50).
     *
     * @param string $workspace the domain that Google manages for the company of this person
     */
    public function holdsMailbox(string $email, string $workspace): bool
    {
        $domain = substr((string) strrchr($email, '@'), 1);

        return match ($this) {
            self::Google => $domain === 'gmail.com' || ($domain !== '' && $domain === $workspace),
            self::Apple => in_array($domain, self::MAILBOXES_OF_APPLE, true),
        };
    }
}
