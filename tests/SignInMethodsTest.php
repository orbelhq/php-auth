<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use LogicException;
use Orbel\Package\DeclaredFile;
use Orbel\SignIn\Otps\EmailOtp;
use Orbel\SignIn\Pins\Pin;
use Orbel\SignIn\SignInMethod;
use Orbel\SignIn\SignInMethods;
use PHPUnit\Framework\TestCase;

final class SignInMethodsTest extends TestCase
{
    public function testReadsTheLinesOfTheProject(): void
    {
        $lines = SignInMethods::in(self::file('SignInMethod::emailOtp(); SignInMethod::pin();'));

        self::assertEquals([new EmailOtp(), new Pin()], $lines->all());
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
