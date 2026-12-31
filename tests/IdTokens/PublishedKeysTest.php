<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use DateTimeImmutable;
use Orbel\SignIn\IdTokens\PublishedKeys;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class PublishedKeysTest extends TestCase
{
    /** @param array<mixed> $answer */
    #[TestWith([[]], 'nothing')]
    #[TestWith([['keys' => 'none']], 'a text')]
    #[TestWith([['keys' => ['one']]], 'a key that is a text')]
    #[TestWith([['keys' => [['kid' => 'one', 'kty' => 'RSA']]]], 'a key without numbers')]
    #[TestWith([['keys' => [['kid' => 'one', 'kty' => 'oct', 'k' => 'c2VjcmV0']]]], 'a secret')]
    #[TestWith([['keys' => [['kid' => 'one', 'kty' => 'RSA', 'n' => 'AQAB', 'e' => 'AQAB', 'alg' => 'RS512']]]], '512')]
    public function testFindsNoKeyInAStrangeAnswer(array $answer): void
    {
        self::assertNull(PublishedKeys::of($answer, new DateTimeImmutable())->find('one'));
    }
}
