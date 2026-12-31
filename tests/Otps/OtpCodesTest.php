<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Otps;

use Orbel\SignIn\AuthKeys;
use Orbel\SignIn\Otps\OtpCodes;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\ReceivedCode;
use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\TestCase;

final class OtpCodesTest extends TestCase
{
    private const string OLD_KEY = 'an-older-key-of-the-codes-32-ch.';

    public function testAlwaysHasEightDigits(): void
    {
        $codes = array_map(self::codes()->codeOf(...), array_map(strval(...), range(1, 200)));

        self::assertSame([], preg_grep('/\A\d{8}\z/', $codes, PREG_GREP_INVERT));
        self::assertNotSame([], preg_grep('/\A0/', $codes));
        self::assertCount(200, array_unique($codes));
    }

    public function testGivesTheSameCodeAgain(): void
    {
        self::assertSame(self::codes()->codeOf('one'), self::codes()->codeOf('one'));
    }

    public function testRefusesTheCodeOfAnotherRequest(): void
    {
        $codes = self::codes();

        self::assertTrue($codes->isRight(self::received($codes->codeOf('one'))));
        self::assertFalse($codes->isRight(self::received($codes->codeOf('two'))));
    }

    public function testAcceptsACodeThatLeftBeforeTheKeyChanged(): void
    {
        $code = new OtpCodes(AuthKeys::of(self::OLD_KEY))->codeOf('one');

        self::assertFalse(self::codes()->isRight(self::received($code)));
        $changing = new OtpCodes(AuthKeys::of(AuthProject::KEY . ',' . self::OLD_KEY));
        self::assertTrue($changing->isRight(self::received($code)));
    }

    private static function codes(): OtpCodes
    {
        return new OtpCodes(AuthKeys::of(AuthProject::KEY));
    }

    private static function received(string $digits): ReceivedCode
    {
        return new ReceivedCode(OtpPurpose::SignIn, 'one', $digits);
    }
}
