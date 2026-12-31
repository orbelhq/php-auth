<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use InvalidArgumentException;
use Orbel\Config\Settings;
use Orbel\SignIn\IdTokens\AppleKey;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class AppleKeyTest extends TestCase
{
    public function testNamesTheApplicationForFiveMinutes(): void
    {
        $apple = new AppleAccount();
        $before = time();

        $claims = $apple->read(AppleKey::read(new Settings($apple->settings()))?->secretFor('com.example.app') ?? '');

        self::assertEqualsWithDelta([$before, $before + 300], [$claims['iat'] ?? 0, $claims['exp'] ?? 0], 5);
        self::assertSame(
            ['TEAM123456', 'https://appleid.apple.com', 'com.example.app'],
            [$claims['iss'] ?? '', $claims['aud'] ?? '', $claims['sub'] ?? ''],
        );
    }

    public function testSaysWhichKeySigned(): void
    {
        $secret = AppleKey::read(new Settings(new AppleAccount()->settings()))?->secretFor('com.example.app') ?? '';

        $header = (string) base64_decode(explode('.', $secret)[0], true);

        self::assertStringContainsString('"kid":"KEY1234567"', $header);
    }

    public function testReadsAFileWrittenOnOneLine(): void
    {
        $apple = new AppleAccount();
        $file = str_replace("\n", '\n', $apple->privateKey);

        self::assertInstanceOf(
            AppleKey::class,
            AppleKey::read(new Settings($apple->settings(['APPLE_PRIVATE_KEY' => $file]))),
        );
    }

    public function testNeedsNoKeyOnTheMachineOfADeveloper(): void
    {
        self::assertNull(AppleKey::read(new Settings(['ENVIRONMENT' => 'local'])));
    }

    public function testServesWithoutTheButtonOfAppleOnlyWhenItIsGiven(): void
    {
        $given = new Settings(new AppleAccount()->settings());

        self::assertInstanceOf(AppleKey::class, AppleKey::readIfGiven($given));
        self::assertNull(AppleKey::readIfGiven(new Settings([])));
    }

    #[TestWith(['APPLE_TEAM_ID'])]
    #[TestWith(['APPLE_KEY_ID'])]
    #[TestWith(['APPLE_PRIVATE_KEY'])]
    public function testAsksForNothingBeforeTheThreeSettingsAreGiven(string $missing): void
    {
        $given = array_diff_key(new AppleAccount()->settings(), [$missing => true]);

        self::assertNull(AppleKey::readIfGiven(new Settings($given)));
    }

    #[TestWith(['APPLE_TEAM_ID'])]
    #[TestWith(['APPLE_KEY_ID'])]
    #[TestWith(['APPLE_PRIVATE_KEY'])]
    public function testRefusesToStartWithoutASetting(string $name): void
    {
        $this->expectExceptionMessage($name);

        AppleKey::read(new Settings(array_diff_key(new AppleAccount()->settings(), [$name => true])));
    }

    public function testRefusesAKeyThatIsNotOne(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AppleKey::read(new Settings(new AppleAccount()->settings(['APPLE_PRIVATE_KEY' => 'AuthKey.p8'])));
    }

    public function testRefusesAKeyThatAppleNeverGives(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AppleKey::read(new Settings(new AppleAccount('secp384r1')->settings()));
    }
}
