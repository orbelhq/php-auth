<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\SignIn\AuthKeys;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class SecretsTest extends TestCase
{
    private const string OTHER = 'other-key-of-the-codes-32-chars.';

    public function testReadsWhatTheKeyFromBeforeEncrypted(): void
    {
        $encrypted = AuthKeys::of(AuthProject::KEY)->secretsFor('test')->encrypt('secret');

        $changing = AuthKeys::of(self::OTHER . ',' . AuthProject::KEY)->secretsFor('test');

        self::assertSame('secret', $changing->decrypt($encrypted));
    }

    public function testRefusesWhatNoKeyOpens(): void
    {
        $encrypted = AuthKeys::of(AuthProject::KEY)->secretsFor('test')->encrypt('secret');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('AUTH_KEY');

        AuthKeys::of(self::OTHER)->secretsFor('test')->decrypt($encrypted);
    }

    public function testKeepsTwoUsesApart(): void
    {
        $encrypted = AuthKeys::of(AuthProject::KEY)->secretsFor('one')->encrypt('secret');

        $this->expectException(RuntimeException::class);

        AuthKeys::of(AuthProject::KEY)->secretsFor('two')->decrypt($encrypted);
    }
}
