<?php

declare(strict_types=1);

namespace Members\Users\Application;

use Members\Users\Domain\UserId;
use Members\Users\Domain\UserRepository;
use Orbel\Application\Caller;

final readonly class ResumeUser
{
    public function __construct(private UserRepository $users) {}

    public function run(Caller $caller, UserId $userId): void
    {
        $user = $this->users->get($userId);
        $user->resume();
        $this->users->save($user);
    }
}
