<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use LogicException;
use Orbel\SignIn\RequiredLibrary;
use PHPUnit\Framework\TestCase;

final class RequiredLibraryTest extends TestCase
{
    public function testSaysWhatToInstall(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('composer require acme/phones');

        RequiredLibrary::check('Acme\Phones', 'acme/phones', 'SignInMethod::smsOtp()');
    }
}
