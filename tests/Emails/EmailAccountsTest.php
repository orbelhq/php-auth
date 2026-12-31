<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Emails;

use Orbel\Http\Message\Problem;
use Orbel\SignIn\Emails\EmailAccounts;
use Orbel\SignIn\Tests\UsersWithoutEmail;
use PHPUnit\Framework\TestCase;

final class EmailAccountsTest extends TestCase
{
    public function testCreatesNobodyOnceTheProjectStoppedIt(): void
    {
        $accounts = new EmailAccounts(new UsersWithoutEmail(), creator: null);

        $this->expectException(Problem::class);
        $this->expectExceptionMessage('code');

        $accounts->findOrCreate('tom@example.com');
    }
}
