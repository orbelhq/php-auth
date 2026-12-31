<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Security\AccountPart;
use Orbel\Security\SignIn\MfaEnrollments;

/** All that the package keeps of a user, such as a phone, a passkey or a linked account. */
final readonly class Credentials
{
    /**
     * @internal
     * @param list<AccountPart> $parts
     */
    public function __construct(private array $parts, private MfaEnrollments $enrollments) {}

    /** In the action that erases a user, with `$sessions->endAll($userId)`. */
    public function removeAll(string $userId): void
    {
        foreach ($this->parts as $part) {
            $part->revokeAll($userId);
        }

        $this->enrollments->remove($userId);
    }
}
