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

    public Secrets $secrets;

    private function __construct(
        public AuthKeys $keys,
        public int $otpsPerIp,
        public string $service,
        private Settings $given,
    ) {
        $this->secrets = $keys->secretsFor('auth secrets');
    }

    public static function read(Settings $given): self
    {
        $settings = $given->withUsual(self::USUAL);

        return new self(
            AuthKeys::of($settings->text('AUTH_KEY')),
            $settings->integer('OTPS_PER_IP', min: 1),
            $settings->text('SERVICE_NAME'),
            $given,
        );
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
