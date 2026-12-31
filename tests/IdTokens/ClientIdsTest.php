<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use InvalidArgumentException;
use Orbel\Config\Settings;
use Orbel\SignIn\IdTokens\ClientIds;
use Orbel\SignIn\IdTokens\IdentityProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class ClientIdsTest extends TestCase
{
    #[TestWith(['one,,two'], 'an empty name')]
    #[TestWith(['one,'], 'a comma too many')]
    public function testRefusesAListThatIsNotOne(string $given): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('GOOGLE_CLIENT_IDS');

        ClientIds::read(new Settings(['GOOGLE_CLIENT_IDS' => $given]), [IdentityProvider::Google]);
    }

    public function testNeedsTheSettingOfEachLine(): void
    {
        $this->expectExceptionMessage('APPLE_CLIENT_IDS');

        ClientIds::read(new Settings(['GOOGLE_CLIENT_IDS' => 'one']), IdentityProvider::cases());
    }
}
