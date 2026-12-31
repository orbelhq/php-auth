<?php

declare(strict_types=1);

namespace Members\Users\Infrastructure;

use Members\Users\Domain\EmailAddress;
use Members\Users\Domain\User;
use Members\Users\Domain\UserId;
use Members\Users\Domain\UserRepository;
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
    public function findByEmail(EmailAddress $email): ?User
    {
        $id = $this->findIdByEmail($email);

        return $id === null ? null : $this->get($id);
    }

    #[Override]
    public function findIdByEmail(EmailAddress $email): ?UserId
    {
        $rows = $this->reads->rows('SELECT id FROM users WHERE email = ?', $email);

        return $rows === [] ? null : new UserId($rows[0]->text('id'));
    }

    #[Override]
    public function save(User $user): void
    {
        $this->database->save('users', $user);
    }

    #[Override]
    public function remove(User $user): void
    {
        $this->database->remove('users', $user);
    }
}
