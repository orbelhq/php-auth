<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use DateTimeImmutable;
use Orbel\Http\Client\ServiceFailed;
use Orbel\SignIn\IdTokens\PublishedKeys;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class PublishedKeysTest extends TestCase
{
    /** @param array<mixed> $answer */
    #[TestWith([[]], 'nothing')]
    #[TestWith([['keys' => 'none']], 'a text')]
    #[TestWith([['keys' => ['one']]], 'a key that is a text')]
    #[TestWith([['keys' => [['kid' => 'one', 'kty' => 'oct', 'k' => 'c2VjcmV0']]]], 'a secret')]
    #[TestWith([['keys' => [['kid' => 'one', 'kty' => 'RSA', 'n' => 'AQAB', 'e' => 'AQAB', 'alg' => 'RS512']]]], '512')]
    public function testRefusesAnAnswerWithoutAKeyThatSigns(array $answer): void
    {
        $this->expectException(ServiceFailed::class);

        PublishedKeys::of($answer, new DateTimeImmutable());
    }

    public function testFindsNoKeyWithoutNumbers(): void
    {
        $keys = PublishedKeys::of(['keys' => [['kid' => 'one', 'kty' => 'RSA']]], new DateTimeImmutable());

        self::assertNull($keys->find('one'));
    }
}
