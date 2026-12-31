<?php

declare(strict_types=1);

namespace App\Tests\Users;

use App\Users\Application\SuspendUser;
use App\Users\Domain\Role;
use App\Users\Domain\User;
use App\Users\Domain\UserEmail;
use App\Users\Domain\UserId;
use App\Users\Domain\UserRepository;
use Orbel\Security\Password;
use Orbel\Testing\TestProject;
use PHPUnit\Framework\TestCase;

final class SignInTest extends TestCase
{
    public function testAnswersTheSameForAWrongPasswordAndAnUnknownEmail(): void
    {
        $api = new TestProject();
        $wrong = Ada::withPasswordIn($api)->signIn('a wrong password');

        $unknown = $api->post('/v1/sessions', ['email' => 'tom@example.com', 'password' => 'a wrong password']);

        self::assertSame([401, 'wrong_credentials'], [$wrong->status, $wrong->code]);
        self::assertSame($wrong->body, $unknown->body);
    }

    public function testSaysThatAUserIsSuspendedOnlyToTheRightPassword(): void
    {
        $api = new TestProject();
        $ada = Ada::withPasswordIn($api);
        $api->run(SuspendUser::class, userId: $ada->id->value);

        self::assertSame('user_suspended', $ada->signIn(Ada::PASSWORD)->code);
        self::assertSame('wrong_credentials', $ada->signIn('a wrong password')->code);
    }

    public function testRefusesAPasswordThatChangesDuringTheSignIn(): void
    {
        $api = new TestProject();
        $users = self::createStub(UserRepository::class);
        $users->method('findPasswordHash')->willReturn(Password::hash(Ada::PASSWORD));
        $users->method('findByEmail')->willReturn(User::create(UserId::new(), new UserEmail(Ada::EMAIL), Role::Member));
        $api->replace(UserRepository::class, $users);

        $answer = $api->post('/v1/sessions', ['email' => Ada::EMAIL, 'password' => Ada::PASSWORD]);

        self::assertSame([401, 'wrong_credentials'], [$answer->status, $answer->code]);
    }
}
