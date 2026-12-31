<?php

declare(strict_types=1);

namespace App\Users\Domain;

enum Role: string
{
    case Member = 'member';
    case Team = 'team';
    case Admin = 'admin';

    public function includes(self $role): bool
    {
        return $this === $role || ($this === self::Admin && $role === self::Team);
    }
}
