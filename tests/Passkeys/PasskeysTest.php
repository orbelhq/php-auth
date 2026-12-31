<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\Passkeys\KeptPasskey;
use Orbel\SignIn\Passkeys\NewCredential;
use Orbel\SignIn\Passkeys\Passkeys;
use Orbel\SignIn\Passkeys\PasskeyUse;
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
        $passkeys = self::passkeysIn($transaction);
        $use = new PasskeyUse(new KeptPasskey('gone', 'ada', '{}'), '{}');

        $this->expectExceptionObject(AuthProblem::wrongPasskey());

        $transaction->run(static fn() => $passkeys->noteUse($use));
    }

    /** Two copies of a passkey sign at the same time, with the same counter. */
    public function testAcceptsOneOfTwoUsesAtOnce(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());
        $transaction = new AuthDatabase($project)->transaction;
        $passkeys = self::passkeysIn($transaction);
        $hash = NewCredential::hashOf($passkey->device->id);
        $known = $transaction->run(static fn(): KeptPasskey => $passkeys->find($hash));
        $use = new PasskeyUse($known, '{"counter": 8}');
        $transaction->run(static fn() => $passkeys->noteUse($use));

        $this->expectExceptionObject(AuthProblem::wrongPasskey());

        $transaction->run(static fn() => $passkeys->noteUse($use));
    }

    private static function passkeysIn(Transaction $transaction): Passkeys
    {
        return new Passkeys($transaction, $transaction, isMfaAsked: false, isExempted: false);
    }
}
