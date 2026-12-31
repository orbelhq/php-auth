<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use Orbel\Http\Message\Problem;
use Orbel\SignIn\Phones\PhoneAccounts;
use Orbel\SignIn\Phones\Phones;
use Orbel\SignIn\Tests\AuthDatabase;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class PhoneAccountsTest extends TestCase
{
    public function testCreatesNobodyOnceTheProjectStoppedIt(): void
    {
        $transaction = new AuthDatabase(UserPhone::projectWithSms())->transaction;
        $accounts = new PhoneAccounts(new Phones($transaction), creator: null);

        $this->expectException(Problem::class);
        $this->expectExceptionMessage('code');

        $transaction->run(static fn(): string => $accounts->findOrCreate(UserPhone::IVORIAN));
    }
}
