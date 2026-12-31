<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction;
use Orbel\Security\AccountProtection;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\Security\Sessions;
use Orbel\Security\SessionStart;
use Orbel\Security\UserProvider;
use SensitiveParameter;

/** @internal */
final readonly class SignInWithEmailOtp
{
    public function __construct(
        private Transaction $transaction,
        private OtpCheck $check,
        private Otps $otps,
        private UserProvider $users,
        private Sessions $sessions,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] SignInWithEmailOtpInput $input): NewSession|NextStep
    {
        $received = new ReceivedCode(OtpPurpose::SignIn, $input->id, $input->code);
        $userId = $this->check->check($caller, $received)->userId;

        return $this->transaction->run(function () use ($caller, $input, $userId): NewSession|NextStep {
            $this->otps->finish($input->id);
            $this->users->checkCanSignIn($userId);
            $email = (string) $this->users->getEmail($userId);
            new AccountProtection($this->transaction)->notePlace($email, $caller);

            return $this->sessions->start($caller, new SessionStart($userId, $input->deviceName));
        });
    }
}
