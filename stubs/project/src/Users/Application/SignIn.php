<?php

declare(strict_types=1);

namespace App\Users\Application;

use App\Users\Domain\UserRepository;
use Orbel\Application\Caller;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\Security\Password;
use Orbel\Security\Sessions;
use Orbel\Security\SessionStart;
use Orbel\Security\WrongCredentials;

final readonly class SignIn
{
    public function __construct(private UserRepository $users, private Sessions $sessions) {}

    public function run(Caller $caller, SignInInput $input): NewSession|NextStep
    {
        $passwordHash = $this->users->findPasswordHash($input->email);

        if (!Password::verify($input->password, $passwordHash)) {
            throw new WrongCredentials();
        }

        $user = $this->users->findByEmail($input->email);

        if ($user?->passwordHash !== $passwordHash) {
            throw new WrongCredentials();
        }

        $newPasswordHash = self::hashOfAnotherPassword($input);
        $user->checkCanSignInWithPassword($newPasswordHash, $caller->now);

        return $this->sessions->start(
            $caller,
            new SessionStart($user->id->value, $input->deviceName, $newPasswordHash),
        );
    }

    /** @return ?string null also when the new password repeats the temporary one, which would then never end */
    private static function hashOfAnotherPassword(SignInInput $input): ?string
    {
        if ($input->newPassword === null || $input->newPassword === $input->password) {
            return null;
        }

        return Password::hash($input->newPassword);
    }
}
