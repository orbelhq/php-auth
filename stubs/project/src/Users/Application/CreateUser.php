<?php

declare(strict_types=1);

namespace App\Users\Application;

use App\Users\Domain\User;
use App\Users\Domain\UserId;
use App\Users\Domain\UserRepository;
use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\Security\Password;

/** `orbel run CreateUser email=ada@example.com role=admin` */
final readonly class CreateUser
{
    public function __construct(private UserRepository $users) {}

    public function run(Caller $caller, CreateUserInput $input): TemporaryPasswordView
    {
        $password = Password::generate();
        $user = User::create(UserId::new(), $input->email, $input->role);
        $user->setTemporaryPassword(Password::hash($password), $caller->now);
        $this->users->save($user);
        Log::info('user_created', 'A user was created', [
            'user.id' => $caller->id,
            'user.target.id' => $user->id->value,
            'client.address' => $caller->address,
        ]);

        return new TemporaryPasswordView($user->id, $password);
    }
}
