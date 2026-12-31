<?php

declare(strict_types=1);

namespace Orbel\SignIn\Emails;

use Orbel\Application\Caller;
use Orbel\Persistence\Outbox;
use Orbel\Persistence\Transaction;
use Orbel\Security\AccountProtection;
use Orbel\Security\Sessions;
use Orbel\Security\UserProvider;
use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\Emails\Events\EmailReplaced;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\Otps;

/** @internal */
final readonly class EmailChange
{
    public function __construct(
        private Transaction $transaction,
        private Otps $otps,
        private UserProvider $users,
        private Sessions $sessions,
        private Outbox $outbox,
    ) {}

    /** The refusal of an email that somebody has leaves the code as it is. */
    public function run(Caller $caller, string $otpId, string $email): void
    {
        $this->transaction->run(function () use ($caller, $otpId, $email): void {
            $this->otps->finish($otpId);
            $this->refuseTaken($caller, $email);
            $old = $this->users->getEmail($caller->id);
            $this->users->changeEmail($caller->id, $email);
            new AccountProtection($this->transaction)->notePlace($email, $caller);
            $this->sessions->endAll($caller->id);

            if ($old !== null) {
                $this->tell($caller, $old);
            }
        });
    }

    private function refuseTaken(Caller $caller, string $email): void
    {
        $owner = $this->users->findByEmail($email);

        if ($owner !== null && $owner !== $caller->id) {
            throw AuthProblem::emailTaken();
        }
    }

    /** Without a user, so that nothing cuts it: this message must leave (J32). */
    private function tell(Caller $caller, string $oldEmail): void
    {
        $kept = $this->otps->add(new OtpRequest(OtpPurpose::EmailReplaced, '', $oldEmail), $caller->now);
        $this->outbox->add("otps {$kept->id}", [new EmailReplaced($kept->id)]);
    }
}
