<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\Security\Sessions;
use Orbel\Security\SessionStart;
use Orbel\Security\UserProvider;
use SensitiveParameter;

/** A passkey is two proofs: a project can name it after `SignInMethod::mfa()->exceptAfter(…)`. */
final readonly class SignInWithPasskey
{
    /** @internal */
    public function __construct(
        private Transaction $transaction,
        private PasskeyCheck $check,
        private Passkeys $passkeys,
        private UserProvider $users,
        private Sessions $sessions,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] SignInWithPasskeyInput $input): NewSession|NextStep
    {
        $passkey = $this->check->check($caller, $input);

        return $this->transaction->run(function () use ($caller, $input, $passkey): NewSession|NextStep {
            $this->passkeys->noteUse($passkey);
            $this->users->checkCanSignIn($passkey->userId);

            return $this->sessions->start($caller, new SessionStart($passkey->userId, $input->deviceName));
        });
    }
}
