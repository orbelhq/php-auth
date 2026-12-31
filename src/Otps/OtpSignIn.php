<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\Security\Sessions;
use Orbel\Security\SessionStart;
use Orbel\Security\SignIn\AccountProtection;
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
        private OtpAccounts $accounts,
        private Sessions $sessions,
    ) {}

    public function run(
        Caller $caller,
        OtpPurpose $purpose,
        #[SensitiveParameter]
        SignInWithOtpInput $input,
    ): NewSession|NextStep {
        $request = $this->check->check($caller, new ReceivedCode($purpose, $input->id, $input->code));

        return $this->transaction->run(function () use ($caller, $purpose, $input, $request): NewSession|NextStep {
            $userId = $request->userId === '' ? $this->findOrCreate($request) : $request->userId;
            $this->otps->finish($input->id);
            $this->users->checkCanSignIn($userId);

            if ($purpose === OtpPurpose::SignIn) {
                $this->notePlace($caller, $userId);
            }

            return $this->sessions->start($caller, new SessionStart($userId, $input->deviceName));
        });
    }

    /** Two codes of the same contact can come back together: the second one waits here, then finds the account. */
    private function findOrCreate(OtpRequest $request): string
    {
        $this->transaction->lock("new account {$request->contact}");
        $userId = $this->accounts->findOrCreate($request->contact);
        $this->otps->giveTo($userId, $request);

        return $userId;
    }

    /** Only a code received by email makes a place known (J5). */
    private function notePlace(Caller $caller, string $userId): void
    {
        new AccountProtection($this->transaction)->notePlace((string) $this->users->getEmail($userId), $caller);
    }
}
