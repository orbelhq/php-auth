<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use InvalidArgumentException;
use Orbel\Config\Settings;

/**
 * The domain of the passkeys, with the websites and the Android applications that can use them (J46).
 *
 * @internal
 */
final readonly class PasskeySite
{
    private const string NAME = '/\A(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*\z/';

    private const string FINGERPRINT = '/\A[0-9A-F]{2}(?::[0-9A-F]{2}){31}\z/i';

    private const string LOCALHOST = 'localhost';

    private const string NONE = 'none';

    private const array USUAL = [
        'ENVIRONMENT' => 'production',
        'ALLOWED_ORIGINS' => self::NONE,
        'PASSKEY_ANDROID_CERTIFICATES' => self::NONE,
    ];

    /** @param list<string> $origins as a browser or Android writes them */
    private function __construct(public string $domain, public array $origins) {}

    public static function read(Settings $given): self
    {
        $settings = $given->withUsual(self::USUAL);
        $isLocal = $settings->text('ENVIRONMENT') === 'local';
        $domain = self::domain($settings, $isLocal);
        $websites = array_filter(
            self::list($settings, 'ALLOWED_ORIGINS'),
            static fn(string $origin): bool => self::isInside($domain, $origin)
                && ($isLocal || str_starts_with($origin, 'https://')),
        );
        $applications = array_map(self::application(...), self::list($settings, 'PASSKEY_ANDROID_CERTIFICATES'));

        return new self($domain, ["https://{$domain}", ...array_values($websites), ...$applications]);
    }

    private static function domain(Settings $settings, bool $isLocal): string
    {
        $domain = $settings->withUsual($isLocal ? ['PASSKEY_DOMAIN' => self::LOCALHOST] : [])->text('PASSKEY_DOMAIN');
        $isRight = preg_match(self::NAME, $domain) === 1 || ($isLocal && $domain === self::LOCALHOST);

        return $isRight ? $domain : throw new InvalidArgumentException(
            'PASSKEY_DOMAIN is wrong. Write a domain such as example.com, without https:// (J46).',
        );
    }

    /** @return list<string> */
    private static function list(Settings $settings, string $name): array
    {
        $text = $settings->text($name);

        return $text === self::NONE ? [] : array_map(trim(...), explode(',', $text));
    }

    private static function isInside(string $domain, string $origin): bool
    {
        return str_ends_with('.' . parse_url($origin, PHP_URL_HOST), ".{$domain}");
    }

    /** The name that the Credential Manager of Android gives to an application. */
    private static function application(string $fingerprint): string
    {
        if (preg_match(self::FINGERPRINT, $fingerprint) !== 1) {
            throw new InvalidArgumentException(
                'PASSKEY_ANDROID_CERTIFICATES is wrong. Write each SHA-256 fingerprint such as 14:6D:E9:..., '
                . 'with commas between them (J46).',
            );
        }

        $bytes = (string) hex2bin(str_replace(':', '', $fingerprint));

        return 'android:apk-key-hash:' . rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
