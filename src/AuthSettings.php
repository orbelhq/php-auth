<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Config\Settings;
use Orbel\SignIn\IdTokens\AppleKey;
use Orbel\SignIn\IdTokens\ClientIds;
use Orbel\SignIn\IdTokens\IdentityProvider;
use Orbel\SignIn\Passkeys\PasskeySite;

/** @internal */
final readonly class AuthSettings
{
    public const array NAMES = [
        'AUTH_KEY',
        'OTPS_PER_IP',
        'PASSKEY_DOMAIN',
        'PASSKEY_ANDROID_CERTIFICATES',
        'GOOGLE_CLIENT_IDS',
        'APPLE_CLIENT_IDS',
        'APPLE_TEAM_ID',
        'APPLE_KEY_ID',
        'APPLE_PRIVATE_KEY',
    ];

    private const array USUAL = ['OTPS_PER_IP' => '30', 'SERVICE_NAME' => 'app'];

    private Settings $withUsual;

    public function __construct(private Settings $given)
    {
        $this->withUsual = $given->withUsual(self::USUAL);
    }

    /** @return array<string, string> what a project without any setting needs to run its tests */
    public static function forTests(): array
    {
        return [
            'AUTH_KEY' => bin2hex(random_bytes(32)),
            'GOOGLE_CLIENT_IDS' => 'test',
            'APPLE_CLIENT_IDS' => 'test',
        ];
    }

    public function keys(): AuthKeys
    {
        return AuthKeys::of($this->withUsual->text('AUTH_KEY'));
    }

    public function secrets(): Secrets
    {
        return $this->keys()->secretsFor('auth secrets');
    }

    public function otpsPerIp(): int
    {
        return $this->withUsual->integer('OTPS_PER_IP', min: 1);
    }

    public function service(): string
    {
        return $this->withUsual->text('SERVICE_NAME');
    }

    /** Only `SignInMethod::passkey()` asks for it: a project without this line has no domain to give. */
    public function passkeySite(): PasskeySite
    {
        return PasskeySite::read($this->given);
    }

    /** @param list<IdentityProvider> $providers the ones that a line names */
    public function clientIds(array $providers): ClientIds
    {
        return ClientIds::read($this->given, $providers);
    }

    /** @return ?AppleKey null without the button of Apple, and on the machine of a developer who has no key */
    public function appleKey(ClientIds $clientIds): ?AppleKey
    {
        return $clientIds->isUsed(IdentityProvider::Apple)
            ? AppleKey::read($this->given)
            : null;
    }

    /** @return ?AppleKey null when the project never had the button of Apple */
    public function givenAppleKey(): ?AppleKey
    {
        return AppleKey::readIfGiven($this->given);
    }
}
