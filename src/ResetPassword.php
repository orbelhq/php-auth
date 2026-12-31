<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\Password;
use Orbel\Security\Sessions;
use Orbel\Security\SignIn\AccountProtection;
use Orbel\Security\SignIn\MfaEnrollments;
use Orbel\Security\UserProvider;
use Orbel\SignIn\Otps\OtpCheck;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\Otps;
use Orbel\SignIn\Otps\ReceivedCode;
use SensitiveParameter;

/** Changes the password of a user who read the code of `ForgotPassword`. It opens no session. */
final readonly class ResetPassword
{
    /** @internal */
    public function __construct(
        private Transaction $transaction,
        private OtpCheck $check,
        private Otps $otps,
        private UserProvider $users,
        private Sessions $sessions,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] ResetPasswordInput $input): void
    {
        $received = new ReceivedCode(OtpPurpose::NewPassword, $input->id, $input->code);
        $userId = $this->check->check($caller, $received)->userId;
        $hash = Password::hash($input->newPassword);

        $this->transaction->run(function () use ($caller, $input, $userId, $hash): void {
            $this->otps->finish($input->id);
            $this->noteMailbox($caller, $userId);
            $this->users->changePassword($userId, $hash);
            $this->sessions->endAllForNewPassword($userId);
        });

        Log::info('authn_password_change', 'A user chose a new password', [
            'user.id' => $userId,
            'client.address' => $caller->address,
        ]);
    }

    /** It lets this user in while somebody attacks the account (J5), and adds no second proof alone (J43). */
    private function noteMailbox(Caller $caller, string $userId): void
    {
        $email = (string) $this->users->getEmail($userId);
        new AccountProtection($this->transaction)->notePlace($email, $caller);
        new MfaEnrollments($this->transaction)->notePasswordByEmail($userId);
    }
}
