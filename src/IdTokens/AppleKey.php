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
    private const string PRIVATE_KEY = 'APPLE_PRIVATE_KEY';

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
        $settings = $given->withUsual(['ENVIRONMENT' => 'production', self::PRIVATE_KEY => 'none']);
        $isAbsent = $settings->text(self::PRIVATE_KEY) === 'none';

        return $isAbsent && $settings->text('ENVIRONMENT') === 'local' ? null : new self(
            $given->text('APPLE_TEAM_ID'),
            $given->text('APPLE_KEY_ID'),
            self::privateKey($given->text(self::PRIVATE_KEY)),
        );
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
