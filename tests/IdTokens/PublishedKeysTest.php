<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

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

        PublishedKeys::of($answer, 0);
    }

    /** @param array<string, mixed> $numbers */
    #[TestWith([[]], 'no number')]
    #[TestWith([['e' => 'AQAB', 'n' => ['AQAB']]], 'a list in the place of a number')]
    public function testFindsNoKeyWithoutNumbers(array $numbers): void
    {
        $keys = PublishedKeys::of(['keys' => [['kid' => 'one', 'kty' => 'RSA', ...$numbers]]], 0);

        self::assertNull($keys->find('one'));
    }
}
