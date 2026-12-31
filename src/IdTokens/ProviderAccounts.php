<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\UserProvider;
use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\UserCreator;

/**
 * Whose account an account of Google or Apple opens.
 *
 * @internal
 */
final readonly class ProviderAccounts
{
    /** @param ?UserCreator $creator null when this line creates no account */
    public function __construct(
        private Transaction $transaction,
        private AccountLinks $links,
        private UserProvider $users,
        private ?UserCreator $creator,
    ) {}

    /** Inside of a transaction. */
    public function findOrCreate(Identity $identity): string
    {
        return $this->links->findUser($identity) ?? $this->create($identity);
    }

    /** Two first tokens can come together, or one with a code of the same email: the second one waits here. */
    private function create(Identity $identity): string
    {
        $contact = $identity->email ?? "{$identity->provider->value} {$identity->subject}";
        $this->transaction->lock("new account {$contact}");

        return $this->links->findUser($identity) ?? $this->createAlone($identity);
    }

    private function createAlone(Identity $identity): string
    {
        if ($identity->email !== null && $this->users->findByEmail($identity->email) !== null) {
            throw AuthProblem::accountExists();
        }

        $userId = $this->creator?->create($identity->email) ?? throw AuthProblem::accountNotLinked();
        $this->links->add($userId, $identity);

        return $userId;
    }
}
