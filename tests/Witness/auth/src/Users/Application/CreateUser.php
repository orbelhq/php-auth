<?php

declare(strict_types=1);

namespace Members\Users\Application;

use Members\Users\Domain\User;
use Members\Users\Domain\UserId;
use Members\Users\Domain\UserRepository;
use Orbel\Application\Caller;
use Orbel\Security\Password;

final readonly class CreateUser
{
    public function __construct(private UserRepository $users) {}

    public function run(Caller $caller, CreateUserInput $input): UserView
    {
        $hash = $input->password === null ? null : Password::hash($input->password);
        $user = new User(UserId::new(), $input->email, $hash);
        $this->users->save($user);

        return new UserView($user->id);
    }
}
