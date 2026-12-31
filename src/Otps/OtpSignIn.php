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

/**
 * Opens a session for the user who read the code, wherever it arrived.
 *
 * @internal
 */
final readonly class OtpSignIn
{
    public function __construct(
        private Transaction $transaction,
        private OtpCheck $check,
        private Otps $otps,
        private UserProvider $users,
        private Sessions $sessions,
    ) {}

    public function run(
        Caller $caller,
        OtpPurpose $purpose,
        #[SensitiveParameter]
        SignInWithOtpInput $input,
    ): NewSession|NextStep {
        $userId = $this->check->check($caller, new ReceivedCode($purpose, $input->id, $input->code))->userId;

        return $this->transaction->run(function () use ($caller, $purpose, $input, $userId): NewSession|NextStep {
            $this->otps->finish($input->id);
            $this->users->checkCanSignIn($userId);

            if ($purpose === OtpPurpose::SignIn) {
                $this->notePlace($caller, $userId);
            }

            return $this->sessions->start($caller, new SessionStart($userId, $input->deviceName));
        });
    }

    /** Only a code received by email makes a place known (J5). */
    private function notePlace(Caller $caller, string $userId): void
    {
        new AccountProtection($this->transaction)->notePlace((string) $this->users->getEmail($userId), $caller);
    }
}
