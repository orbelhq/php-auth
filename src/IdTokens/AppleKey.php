<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Firebase\JWT\JWT;
use InvalidArgumentException;
use Orbel\Config\Settings;
use SensitiveParameter;

/**
 * What proves to Apple that a call comes from this project.
 *
 * @link https://developer.apple.com/documentation/accountorganizationaldatasharing/creating-a-client-secret
 * @internal
 */
final readonly class AppleKey
{
    private const string TEAM_ID = 'APPLE_TEAM_ID';

    private const string KEY_ID = 'APPLE_KEY_ID';

    private const string PRIVATE_KEY = 'APPLE_PRIVATE_KEY';

    private const string NONE = 'none';

    private const array ABSENT = [
        self::TEAM_ID => self::NONE,
        self::KEY_ID => self::NONE,
        self::PRIVATE_KEY => self::NONE,
    ];

    private const int SECONDS_OF_A_SECRET = 300;

    private function __construct(
        private string $teamId,
        private string $keyId,
        #[SensitiveParameter]
        private string $privateKey,
    ) {}

    /** @return ?self null on the machine of a developer who has none */
    public static function read(Settings $given): ?self
    {
        $environment = $given->withUsual(['ENVIRONMENT' => 'production'])->text('ENVIRONMENT');

        return $environment === 'local' ? self::readIfGiven($given) : self::readNow($given);
    }

    /** Without the button of Apple, some people who left can still wait for it. */
    public static function readIfGiven(Settings $given): ?self
    {
        $isAbsent = static fn(string $name): bool => $given->withUsual(self::ABSENT)->text($name) === self::NONE;

        return array_any(array_keys(self::ABSENT), $isAbsent) ? null : self::readNow($given);
    }

    /** @return string a JWT that names this application for five minutes */
    public function secretFor(string $clientId): string
    {
        $now = time();

        return JWT::encode([
            'iss' => $this->teamId,
            'iat' => $now,
            'exp' => $now + self::SECONDS_OF_A_SECRET,
            'aud' => 'https://appleid.apple.com',
            'sub' => $clientId,
        ], $this->privateKey, 'ES256', $this->keyId);
    }

    private static function readNow(Settings $given): self
    {
        return new self(
            $given->text(self::TEAM_ID),
            $given->text(self::KEY_ID),
            self::privateKey($given->text(self::PRIVATE_KEY)),
        );
    }

    /** @param string $setting the file `.p8`, whose lines can be written `\n` */
    private static function privateKey(#[SensitiveParameter] string $setting): string
    {
        $file = str_replace('\n', "\n", $setting);
        $key = openssl_pkey_get_private($file);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        $curve = is_array($details) && is_array($details['ec'] ?? null) ? $details['ec']['curve_name'] ?? '' : '';

        return $curve === 'prime256v1' ? $file : throw new InvalidArgumentException(
            self::PRIVATE_KEY . ' is wrong. Give the whole file .p8 that Apple gave, with its lines (J52).',
        );
    }
}
