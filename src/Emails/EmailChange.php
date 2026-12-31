<?php

declare(strict_types=1);

namespace Orbel\SignIn\Emails;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\SignIn\AccountProtection;
use Orbel\Security\UserProvider;
use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;

/** @internal */
final readonly class EmailChange
{
    public function __construct(private UserProvider $users, private Transaction $transaction) {}

    /** @return ?OtpRequest the message for the old email */
    public function replace(Caller $caller, string $email): ?OtpRequest
    {
        $this->refuseTaken($caller, $email);
        $old = $this->users->getEmail($caller->id);
        $this->users->changeEmail($caller->id, $email);
        new AccountProtection($this->transaction)->notePlace($email, $caller);

        return $old === null ? null : OtpRequest::toOldContact(OtpPurpose::EmailReplaced, $old);
    }

    private function refuseTaken(Caller $caller, string $email): void
    {
        $owner = $this->users->findByEmail($email);

        if ($owner !== null && $owner !== $caller->id) {
            throw AuthProblem::emailTaken();
        }
    }
}
