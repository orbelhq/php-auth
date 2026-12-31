<?php

declare(strict_types=1);

namespace App\Users\Domain;

use App\Users\Domain\Errors\PasswordChangeRequired;
use App\Users\Domain\Errors\TemporaryPasswordExpired;
use App\Users\Domain\Errors\UserSuspended;
use DateTimeImmutable;
use Orbel\Domain\AggregateRoot;

final class User extends AggregateRoot
{
    private const string LIFE_OF_A_TEMPORARY_PASSWORD = '+7 days';

    /**
     * @param ?UserEmail $email null for a user who came with a phone
     * @param ?string $passwordHash null for a user who never chose one
     * @param ?DateTimeImmutable $passwordExpiresAt null once the user chose the password
     */
    private function __construct(
        public readonly UserId $id,
        public private(set) ?UserEmail $email,
        public private(set) ?string $passwordHash,
        public private(set) ?DateTimeImmutable $passwordExpiresAt,
        public readonly Role $role,
        public private(set) bool $isSuspended,
    ) {}

    public static function create(UserId $id, UserEmail $email, Role $role): self
    {
        return new self($id, $email, null, null, $role, false);
    }

    /** Not a temporary one: it soon ends, and the user would have no way to sign in any more. */
    public function hasPassword(): bool
    {
        return $this->passwordHash !== null && $this->passwordExpiresAt === null;
    }

    public function checkCanSignIn(): void
    {
        UserSuspended::when($this->isSuspended);
    }

    /** A temporary password only serves to choose another one. */
    public function checkCanSignInWithPassword(?string $newPasswordHash, DateTimeImmutable $now): void
    {
        $this->checkCanSignIn();
        TemporaryPasswordExpired::when($this->passwordExpiresAt !== null && $this->passwordExpiresAt <= $now);
        PasswordChangeRequired::when($this->passwordExpiresAt !== null && $newPasswordHash === null);
    }

    public function setTemporaryPassword(string $passwordHash, DateTimeImmutable $now): void
    {
        $this->passwordHash = $passwordHash;
        $this->passwordExpiresAt = $now->modify(self::LIFE_OF_A_TEMPORARY_PASSWORD);
    }

    public function changePassword(string $passwordHash): void
    {
        $this->passwordHash = $passwordHash;
        $this->passwordExpiresAt = null;
    }

    public function changeEmail(UserEmail $email): void
    {
        $this->email = $email;
    }

    public function suspend(): void
    {
        $this->isSuspended = true;
    }

    public function resume(): void
    {
        $this->isSuspended = false;
    }
}
