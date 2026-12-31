<?php

declare(strict_types=1);

namespace App\Users\Domain;

interface UserRepository
{
    public function get(UserId $id): User;

    public function findByEmail(UserEmail $email): ?User;

    /** Holds no line: tries that wait for each other would say that this email has an account. */
    public function findPasswordHash(UserEmail $email): ?string;

    /** A suspended user has no role any more. */
    public function hasRole(string $userId, Role $role): bool;

    public function save(User $user): void;
}
