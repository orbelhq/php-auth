<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Config\Settings;
use Orbel\SignIn\Passkeys\PasskeySite;

/** @internal */
final readonly class AuthSettings
{
    public const array NAMES = ['AUTH_KEY', 'OTPS_PER_IP', 'PASSKEY_DOMAIN', 'PASSKEY_ANDROID_CERTIFICATES'];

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
}
