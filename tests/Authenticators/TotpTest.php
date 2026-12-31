<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Authenticators;

use Orbel\SignIn\Authenticators\Totp;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class TotpTest extends TestCase
{
    /** The secret of RFC 6238, appendix B. */
    private const string SECRET = '12345678901234567890';

    #[TestWith([59, '287082'], '1970')]
    #[TestWith([1111111109, '081804'], 'a code that begins with 0')]
    #[TestWith([1111111111, '050471'], '2005')]
    #[TestWith([1234567890, '005924'], '2009')]
    #[TestWith([2000000000, '279037'], '2033')]
    #[TestWith([20000000000, '353130'], '2603')]
    public function testGivesTheCodesOfTheStandard(int $now, string $code): void
    {
        self::assertSame(intdiv($now, 30), Totp::step(self::SECRET, $code, $now));
    }

    #[TestWith([-60, false], 'two steps late')]
    #[TestWith([-30, true], 'one step late')]
    #[TestWith([30, true], 'one step early')]
    #[TestWith([60, false], 'two steps early')]
    public function testAcceptsTheCodeOfOneStepAround(int $seconds, bool $isAccepted): void
    {
        $now = 1111111109 - $seconds;

        self::assertSame($isAccepted, Totp::step(self::SECRET, '081804', $now) !== null);
    }

    public function testRefusesTheEightDigitsOfTheSameNumber(): void
    {
        self::assertNull(Totp::step(self::SECRET, '94287082', 59));
    }

    public function testWritesASecretInBase32(): void
    {
        self::assertSame('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', Totp::text(self::SECRET));
    }

    public function testGivesAnAddressThatNamesTheServiceAndTheAccount(): void
    {
        self::assertSame(
            'otpauth://totp/Ada%20%26%20Co:ada%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
            . '&issuer=Ada%20%26%20Co',
            Totp::uri(self::SECRET, 'Ada & Co', 'ada@example.com'),
        );
    }

    public function testDrawsASecretOf160Bits(): void
    {
        self::assertSame(20, strlen(Totp::newSecret()));
        self::assertNotSame(Totp::newSecret(), Totp::newSecret());
    }
}
