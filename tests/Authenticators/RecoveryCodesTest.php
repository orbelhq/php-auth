<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Authenticators;

use Orbel\SignIn\Authenticators\RecoveryCodes;
use Orbel\SignIn\Tests\AuthDatabase;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class RecoveryCodesTest extends TestCase
{
    public function testRefusesTheCodeOfSomebodyElse(): void
    {
        $transaction = new AuthDatabase(new AuthProject(folder: WitnessFolder::of('mfa')))->transaction;
        $codes = new RecoveryCodes($transaction);
        $code = $transaction->run(static fn(): string => $codes->replace('ada')[0]->value ?? '');

        self::assertFalse($transaction->run(static fn(): bool => $codes->accept('tom', $code)));
        self::assertTrue($transaction->run(static fn(): bool => $codes->accept('ada', $code)));
    }
}
