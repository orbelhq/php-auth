<?php

declare(strict_types=1);

namespace App\Users\Infrastructure;

use App\Users\Domain\Role;
use App\Users\Domain\User;
use App\Users\Domain\UserEmail;
use App\Users\Domain\UserId;
use App\Users\Domain\UserRepository;
use Orbel\Persistence\Database;
use Orbel\Persistence\Reads;
use Override;

final readonly class SqlUserRepository implements UserRepository
{
    public function __construct(private Database $database, private Reads $reads) {}

    #[Override]
    public function get(UserId $id): User
    {
        return $this->database->get(User::class, 'FROM users WHERE id = ?', $id);
    }

    #[Override]
    public function findByEmail(UserEmail $email): ?User
    {
        $id = $this->findIdByEmail($email);

        return $id === null ? null : $this->get($id);
    }

    #[Override]
    public function findIdByEmail(UserEmail $email): ?UserId
    {
        $row = array_first($this->reads->rows('SELECT id FROM users WHERE email = ?', $email));

        return $row === null ? null : new UserId($row->text('id'));
    }

    #[Override]
    public function findPasswordHash(UserEmail $email): ?string
    {
        $row = array_first($this->reads->rows('SELECT password_hash FROM users WHERE email = ?', $email));

        return $row === null || $row->isEmpty('password_hash') ? null : $row->text('password_hash');
    }

    #[Override]
    public function hasRole(string $userId, Role $role): bool
    {
        $sql = 'SELECT role FROM users WHERE id = ? AND is_suspended = ?';
        $row = array_first($this->reads->rows($sql, $userId, false));

        return $row !== null && Role::from($row->text('role'))->includes($role);
    }

    #[Override]
    public function save(User $user): void
    {
        $this->database->save('users', $user);
    }
}
