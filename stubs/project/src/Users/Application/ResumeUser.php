<?php

declare(strict_types=1);

namespace App\Users\Application;

use App\Users\Domain\UserId;
use App\Users\Domain\UserRepository;
use Orbel\Application\Caller;
use Orbel\Observability\Log;

/** The opposite of `SuspendUser`: the user can sign in again. */
final readonly class ResumeUser
{
    public function __construct(private UserRepository $users) {}

    public function run(Caller $caller, UserId $userId): void
    {
        $user = $this->users->get($userId);
        $user->resume();
        $this->users->save($user);
        Log::info('user_resumed', 'A user can sign in again', [
            'user.id' => $caller->id,
            'user.target.id' => $userId->value,
            'client.address' => $caller->address,
        ]);
    }
}
