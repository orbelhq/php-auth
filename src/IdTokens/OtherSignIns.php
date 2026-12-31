<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Security\UserProvider;
use Orbel\SignIn\Phones\Phones;

/**
 * What still opens an account without one of its links. A passkey and a PIN do not count: their device gets lost (J51).
 *
 * @internal
 */
final readonly class OtherSignIns
{
    /**
     * @param ?Phones $phones null when the project sends no code by SMS
     * @param bool $sendsEmails whether a code by email opens a session
     */
    public function __construct(
        private UserProvider $users,
        private ClientIds $clientIds,
        private ?Phones $phones,
        private bool $sendsEmails,
    ) {}

    /** @param list<string> $providers of the links that stay */
    public function canOpen(string $userId, array $providers): bool
    {
        return array_any($providers, $this->isUsed(...))
            || $this->users->hasPassword($userId)
            || ($this->sendsEmails && $this->users->getEmail($userId) !== null)
            || $this->phones?->findOf($userId) !== null;
    }

    private function isUsed(string $provider): bool
    {
        return $this->clientIds->isUsed(IdentityProvider::from($provider));
    }
}
