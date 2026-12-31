<?php

declare(strict_types=1);

namespace Members\Users\Domain;

interface UserRepository
{
    public function get(UserId $id): User;

    public function findByEmail(EmailAddress $email): ?User;

    public function findIdByEmail(EmailAddress $email): ?UserId;

    public function save(User $user): void;

    public function remove(User $user): void;
}
