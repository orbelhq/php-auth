<?php

declare(strict_types=1);

namespace Members\Users\Application;

use Members\Users\Domain\Errors\ErasureRefused;
use Members\Users\Domain\UserId;
use Members\Users\Domain\UserRepository;
use Orbel\Application\Caller;
use Orbel\Security\Sessions;
use Orbel\SignIn\Credentials;

final readonly class EraseUser
{
    public function __construct(
        private UserRepository $users,
        private Sessions $sessions,
        private Credentials $credentials,
    ) {}

    public function run(Caller $caller, UserId $userId, EraseUserInput $input): void
    {
        $user = $this->users->get($userId);
        $this->sessions->endAll($userId->value);
        $this->credentials->removeAll($userId->value);
        $this->users->remove($user);
        ErasureRefused::when($input->isRefused);
    }
}
