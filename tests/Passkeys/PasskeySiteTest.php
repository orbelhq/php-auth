<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use InvalidArgumentException;
use Orbel\Config\Settings;
use Orbel\SignIn\Passkeys\PasskeySite;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class PasskeySiteTest extends TestCase
{
    private const string FINGERPRINT = '14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:'
        . '16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5';

    private const string APPLICATION = 'android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU';

    public function testAcceptsTheDeclaredWebsitesOfTheDomain(): void
    {
        $site = PasskeySite::read(new Settings([
            'PASSKEY_DOMAIN' => 'example.com',
            'ALLOWED_ORIGINS' => 'https://shop.example.com, https://notexample.com,http://old.example.com,'
                . 'https://example.org',
        ]));

        self::assertSame('example.com', $site->domain);
        self::assertSame(['https://example.com', 'https://shop.example.com'], $site->origins);
    }

    public function testAcceptsTheAndroidApplicationsOfTheseCertificates(): void
    {
        $settings = ['PASSKEY_DOMAIN' => 'example.com', 'PASSKEY_ANDROID_CERTIFICATES' => self::FINGERPRINT . ', '
            . strtolower(self::FINGERPRINT)];

        $origins = PasskeySite::read(new Settings($settings))->origins;

        self::assertSame(['https://example.com', self::APPLICATION, self::APPLICATION], $origins);
    }

    public function testNeedsNoSettingOnTheMachineOfADeveloper(): void
    {
        $site = PasskeySite::read(new Settings([
            'ENVIRONMENT' => 'local',
            'ALLOWED_ORIGINS' => 'http://localhost:3000',
        ]));

        self::assertSame(['https://localhost', 'http://localhost:3000'], $site->origins);
    }

    /** @param array<string, string> $settings */
    #[TestWith([[]], 'nothing')]
    #[TestWith([['PASSKEY_DOMAIN' => 'https://example.com']], 'an address')]
    #[TestWith([['PASSKEY_DOMAIN' => 'localhost']], 'the machine of a developer')]
    #[TestWith([['PASSKEY_DOMAIN' => '203.0.113.7']], 'the number of a machine')]
    #[TestWith([['PASSKEY_DOMAIN' => "example.com\n"]], 'a new line')]
    #[TestWith([['PASSKEY_DOMAIN' => 'bad/example.com']], 'a path')]
    #[TestWith([['PASSKEY_DOMAIN' => 'https://example.com', 'ENVIRONMENT' => 'local']], 'an address in local')]
    public function testRefusesWhatIsNoDomain(array $settings): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('PASSKEY_DOMAIN');

        PasskeySite::read(new Settings($settings));
    }

    #[TestWith(['14:6D:E9'], 'a part')]
    #[TestWith([self::FINGERPRINT . ':00'], 'one byte more')]
    #[TestWith(['none:' . self::FINGERPRINT], 'something before')]
    public function testRefusesWhatIsNoFingerprint(string $fingerprint): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('PASSKEY_ANDROID_CERTIFICATES');

        PasskeySite::read(new Settings([
            'PASSKEY_DOMAIN' => 'example.com',
            'PASSKEY_ANDROID_CERTIFICATES' => $fingerprint,
        ]));
    }
}
