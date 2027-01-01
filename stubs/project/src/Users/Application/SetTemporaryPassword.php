<?php

declare(strict_types=1);

namespace App\Users\Application;

use App\Users\Domain\UserId;
use App\Users\Domain\UserRepository;
use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\Security\Password;
use Orbel\Security\Sessions;

/** `orbel run SetTemporaryPassword userId=…` for a user who lost the password. */
final readonly class SetTemporaryPassword
{
    public function __construct(private UserRepository $users, private Sessions $sessions) {}

    public function run(Caller $caller, UserId $userId): TemporaryPasswordView
    {
        $password = Password::generate();
        $user = $this->users->get($userId);
        $user->setTemporaryPassword(Password::hash($password), $caller->now);
        $this->users->save($user);
        $this->sessions->endAllForNewPassword($userId->value);
        Log::info('authn_password_change', 'A user received a temporary password', [
            'user.id' => $caller->id,
            'user.target.id' => $userId->value,
            'client.address' => $caller->address,
        ]);

        return new TemporaryPasswordView($userId, $password);
    }
}
