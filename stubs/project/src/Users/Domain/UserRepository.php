<?php

declare(strict_types=1);

namespace App\Users\Domain;

interface UserRepository
{
    public function get(UserId $id): User;

    public function findByEmail(UserEmail $email): ?User;

    /** Without a lock, as `findPasswordHash`: a request that waits would show that this email has an account. */
    public function findIdByEmail(UserEmail $email): ?UserId;

    public function findPasswordHash(UserEmail $email): ?string;

    /** A suspended user has no role any more. */
    public function hasRole(string $userId, Role $role): bool;

    public function save(User $user): void;
}
