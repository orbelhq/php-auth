<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use LogicException;
use Orbel\Composition\Package\DeclaredFile;
use Orbel\SignIn\Authenticators\SecondProof;
use Orbel\SignIn\Otps\EmailOtp;
use Orbel\SignIn\Pins\Pin;
use Orbel\SignIn\Pins\SignInWithPin;
use Orbel\SignIn\SignInMethod;
use Orbel\SignIn\SignInMethods;
use PHPUnit\Framework\TestCase;
use stdClass;

final class SignInMethodsTest extends TestCase
{
    public function testReadsTheLinesOfTheProject(): void
    {
        $lines = SignInMethods::in(self::file('SignInMethod::emailOtp(); SignInMethod::pin();'));

        self::assertEquals([new EmailOtp(), new Pin()], $lines->all());
    }

    public function testReadsTheWaysThatNeedNoSecondProof(): void
    {
        $line = 'SignInMethod::mfa()->exceptAfter(Orbel\SignIn\Pins\SignInWithPin::class)'
            . '->exceptAfter(stdClass::class);';

        $expected = new SecondProof()->exceptAfter(SignInWithPin::class, stdClass::class);

        self::assertEquals($expected, SignInMethods::in(self::file($line))->secondProof);
    }

    public function testRefusesTheSameLineTwice(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SignInMethod::emailOtp() twice');

        SignInMethods::in(self::file('SignInMethod::emailOtp(); SignInMethod::emailOtp();'));
    }

    public function testRefusesALineElsewhere(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SignInMethods.php');

        SignInMethod::emailOtp();
    }

    private static function file(string $lines): DeclaredFile
    {
        $file = tempnam(sys_get_temp_dir(), 'lines');
        file_put_contents((string) $file, "<?php\n\nuse Orbel\\SignIn\\SignInMethod;\n\n{$lines}\n");

        return new DeclaredFile((string) $file);
    }
}
