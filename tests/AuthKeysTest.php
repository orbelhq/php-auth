<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use InvalidArgumentException;
use Orbel\SignIn\AuthKeys;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class AuthKeysTest extends TestCase
{
    private const string FIRST = 'first-key-of-the-codes-32-chars.';

    private const string SECOND = 'other-key-of-the-codes-32-chars.';

    public function testSignsWithTheNewKeyThenTheOldOne(): void
    {
        $changing = AuthKeys::of(self::SECOND . ',' . self::FIRST);

        self::assertSame(
            [...AuthKeys::of(self::SECOND)->sign('text'), ...AuthKeys::of(self::FIRST)->sign('text')],
            $changing->sign('text'),
        );
    }

    public function testSignsAsTheStandardSays(): void
    {
        $expected = hash_hmac('sha256', 'text', self::FIRST);

        self::assertSame([$expected], AuthKeys::of(self::FIRST)->sign('text'));
    }

    #[TestWith(['only-31-characters-for-this-key'], 'one character too few')]
    #[TestWith([self::FIRST . ','], 'nothing after the comma')]
    #[TestWith([',' . self::FIRST], 'nothing before the comma')]
    #[TestWith([self::FIRST . ',short'], 'an old key that is too short')]
    #[TestWith([self::FIRST . ', ' . self::SECOND], 'a space after the comma')]
    public function testRefusesAWrongKey(string $setting): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('AUTH_KEY');

        AuthKeys::of($setting);
    }
}
