<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Security\AccountPart;
use Orbel\Security\Sessions;
use Orbel\Security\UserProvider;
use SensitiveParameter;

/**
 * A new password puts everybody out, with every way in that a thief may have added (J32).
 *
 * @internal
 */
final readonly class PasswordChange
{
    /** @param list<AccountPart> $alsoEnded what a new email leaves in place */
    public function __construct(private UserProvider $users, private array $alsoEnded) {}

    /** Inside of a transaction. */
    public function run(Sessions $sessions, string $userId, #[SensitiveParameter] string $passwordHash): void
    {
        $this->users->changePassword($userId, $passwordHash);
        $sessions->endAll($userId);

        foreach ($this->alsoEnded as $part) {
            $part->revokeAll($userId);
        }
    }
}
