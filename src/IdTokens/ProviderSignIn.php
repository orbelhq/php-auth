<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\Security\Sessions;
use Orbel\Security\SessionStart;
use Orbel\Security\UserProvider;

/**
 * Opens a session for the person whom a token names.
 *
 * @internal
 */
final readonly class ProviderSignIn
{
    public function __construct(
        private Transaction $transaction,
        private IdTokenCheck $check,
        private ProviderAccounts $accounts,
        private UserProvider $users,
        private Sessions $sessions,
    ) {}

    public function run(Caller $caller, Identity $identity, string $deviceName): NewSession|NextStep
    {
        return $this->transaction->run(function () use ($caller, $identity, $deviceName): NewSession|NextStep {
            $this->check->finish($caller, $identity);
            $userId = $this->accounts->findOrCreate($identity);
            $this->users->checkCanSignIn($userId);

            return $this->sessions->start($caller, new SessionStart($userId, $deviceName));
        });
    }
}
