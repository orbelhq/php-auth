<?php

declare(strict_types=1);

namespace App\Tests\Users;

use App\Users\Domain\Role;
use App\Users\Domain\User;
use App\Users\Domain\UserEmail;
use App\Users\Domain\UserId;
use App\Users\Domain\UserRepository;
use App\Users\Infrastructure\AuthUserProvider;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;

final class AuthUserProviderTest extends TestCase
{
    public function testSaysThatAUserHasAPasswordOnceTheUserChoseIt(): void
    {
        $user = User::create(UserId::new(), new UserEmail(Ada::EMAIL), Role::Member);
        $users = self::createStub(UserRepository::class);
        $users->method('get')->willReturn($user);
        $provider = new AuthUserProvider($users);

        $user->setTemporaryPassword('hash of a temporary password', new DateTimeImmutable());

        self::assertFalse($provider->hasPassword($user->id->value));

        $user->changePassword('hash of the chosen password');

        self::assertTrue($provider->hasPassword($user->id->value));
    }
}
