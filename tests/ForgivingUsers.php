<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Domain\Error\Conflict;
use Orbel\Security\UserProvider;
use Override;

/** A project that takes two emails for the same one when they look alike. */
final readonly class ForgivingUsers implements UserProvider
{
    /** @param ?Conflict $refusal what the project answers when this user signs in */
    public function __construct(private ?Conflict $refusal = null) {}

    #[Override]
    public function findByEmail(string $email): string
    {
        return 'ada';
    }

    #[Override]
    public function getEmail(string $userId): string
    {
        return AuthProject::EMAIL;
    }

    #[Override]
    public function hasPassword(string $userId): bool
    {
        return true;
    }

    #[Override]
    public function checkCanSignIn(string $userId): void
    {
        if ($this->refusal !== null) {
            throw $this->refusal;
        }
    }

    #[Override]
    public function changePassword(string $userId, string $passwordHash): void {}

    #[Override]
    public function changeEmail(string $userId, string $email): void {}
}
