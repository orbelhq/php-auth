<?php

declare(strict_types=1);

namespace Members\Users\Domain;

use Orbel\Domain\AggregateRoot;

final class User extends AggregateRoot
{
    /**
     * @param ?EmailAddress $email null for a user who came with a phone
     * @param ?string $passwordHash null for an invited user, who did not choose a password yet
     */
    public function __construct(
        public readonly UserId $id,
        public private(set) ?EmailAddress $email,
        public private(set) ?string $passwordHash,
        public private(set) bool $isSuspended = false,
    ) {}

    public function changeEmail(EmailAddress $email): void
    {
        $this->email = $email;
    }

    public function changePassword(string $passwordHash): void
    {
        $this->passwordHash = $passwordHash;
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
