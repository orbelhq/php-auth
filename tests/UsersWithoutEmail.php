<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Security\UserProvider;
use Override;

/** Users who sign in with something else, such as a badge. */
final readonly class UsersWithoutEmail implements UserProvider
{
    #[Override]
    public function findByEmail(string $email): null
    {
        return null;
    }

    #[Override]
    public function getEmail(string $userId): null
    {
        return null;
    }

    #[Override]
    public function hasPassword(string $userId): bool
    {
        return true;
    }

    #[Override]
    public function checkCanSignIn(string $userId): void {}

    #[Override]
    public function changePassword(string $userId, string $passwordHash): void {}

    #[Override]
    public function changeEmail(string $userId, string $email): void {}
}
