<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use Orbel\Http\Message\Problem;
use Orbel\SignIn\Passkeys\KeptPasskey;
use Orbel\SignIn\Passkeys\Passkeys;
use Orbel\SignIn\Tests\AuthDatabase;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class PasskeysTest extends TestCase
{
    /** Its signature was right, and its owner removes it before the session opens. */
    public function testRefusesAPasskeyThatIsRemovedMeanwhile(): void
    {
        $transaction = new AuthDatabase(UserPasskey::project())->transaction;
        $passkeys = new Passkeys($transaction, $transaction, isMfaAsked: false, isExempted: false);

        $this->expectException(Problem::class);
        $this->expectExceptionMessage('This passkey is not accepted.');

        $transaction->run(static fn() => $passkeys->noteUse(new KeptPasskey('gone', 'ada', '{}')));
    }
}
