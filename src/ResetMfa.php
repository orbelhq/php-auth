<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\Sessions;
use Orbel\Security\SignIn\MfaEnrollments;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Authenticators\Authenticators;

/** Removes the application of a user who lost the phone, and gives the code to add another one, for one day. */
final readonly class ResetMfa
{
    /** @internal */
    public function __construct(
        private Transaction $transaction,
        private Authenticators $authenticators,
        private UserProvider $users,
        private Sessions $sessions,
    ) {}

    public function run(Caller $caller, string $userId): NewEnrollmentCode
    {
        // The other actions lock in this order too: another one makes them wait for each other.
        $this->authenticators->lock($userId);
        $this->users->getEmail($userId);
        $this->sessions->endAll($userId);
        $this->authenticators->remove($userId);

        $code = new MfaEnrollments($this->transaction)->openForOneDay($userId, $caller->now);

        $this->transaction->afterCommit(static fn() => Log::info('user_mfa_reset', 'The MFA of a user was reset', [
            'user.id' => $caller->id,
            'user.target.id' => $userId,
            'client.address' => $caller->address,
        ]));

        return new NewEnrollmentCode($code);
    }
}
