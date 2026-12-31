<?php

declare(strict_types=1);

namespace Members\Users\Infrastructure;

use Members\Users\Domain\EmailAddress;
use Members\Users\Domain\Errors\UserSuspended;
use Members\Users\Domain\User;
use Members\Users\Domain\UserId;
use Members\Users\Domain\UserRepository;
use Orbel\Security\UserProvider;
use Override;

final readonly class AuthUserProvider implements UserProvider
{
    public function __construct(private UserRepository $users) {}

    #[Override]
    public function findByEmail(string $email): ?string
    {
        return $this->users->findIdByEmail(new EmailAddress($email))?->value;
    }

    #[Override]
    public function getEmail(string $userId): ?string
    {
        return $this->get($userId)->email?->value;
    }

    #[Override]
    public function hasPassword(string $userId): bool
    {
        return $this->get($userId)->passwordHash !== null;
    }

    #[Override]
    public function checkCanSignIn(string $userId): void
    {
        UserSuspended::when($this->get($userId)->isSuspended);
    }

    #[Override]
    public function changePassword(string $userId, string $passwordHash): void
    {
        $user = $this->get($userId);
        $user->changePassword($passwordHash);
        $this->users->save($user);
    }

    #[Override]
    public function changeEmail(string $userId, string $email): void
    {
        $user = $this->get($userId);
        $user->changeEmail(new EmailAddress($email));
        $this->users->save($user);
    }

    private function get(string $userId): User
    {
        return $this->users->get(new UserId($userId));
    }
}
