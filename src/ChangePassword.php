<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\CallerCheck;
use Orbel\Security\Password;
use Orbel\Security\Sessions;
use Orbel\Security\SignIn\MfaEnrollments;
use Orbel\Security\UserProvider;
use SensitiveParameter;

/** The recent sign in is the proof: the old password is not asked again. */
final readonly class ChangePassword
{
    /** @internal */
    public function __construct(
        private Transaction $transaction,
        private UserProvider $users,
        private Sessions $sessions,
        private CallerCheck $callers,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] ChangePasswordInput $input): void
    {
        $hash = Password::hash($input->newPassword);
        $session = $this->callers->authenticate($input->authorization, $caller->address);

        $this->transaction->run(function () use ($caller, $hash, $session): void {
            $this->sessions->refuseEarlierRequest($caller);

            if (!$session->isByPassword()) {
                new MfaEnrollments($this->transaction)->notePasswordByEmail($caller->id);
            }

            $this->users->changePassword($caller->id, $hash);
            $this->sessions->endAllForNewPassword($caller->id);
        });

        Log::info('authn_password_change', 'A user changed their password', [
            'user.id' => $caller->id,
            'client.address' => $caller->address,
        ]);
    }
}
