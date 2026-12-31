<?php

declare(strict_types=1);

namespace Orbel\SignIn\Pins;

use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\NewSession;
use Orbel\Security\NextStep;
use Orbel\Security\Sessions;
use Orbel\Security\SessionStart;
use Orbel\Security\UserProvider;
use Orbel\SignIn\AuthProblem;
use SensitiveParameter;

/** A project names it after `SignInMethod::mfa()->exceptAfter(…)`. */
final readonly class SignInWithPin
{
    /** @internal */
    public function __construct(
        private Transaction $transaction,
        private Pins $pins,
        private UserProvider $users,
        private Sessions $sessions,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] SignInWithPinInput $input): NewSession|NextStep
    {
        $userId = $this->pins->try($input->deviceKey, $input->pin);

        if ($userId === '') {
            Log::warn('authn_login_fail', 'Somebody gave a wrong PIN', ['client.address' => $caller->address]);

            throw AuthProblem::wrongPin();
        }

        return $this->transaction->run(function () use ($caller, $input, $userId): NewSession|NextStep {
            $this->pins->accept($input->deviceKey);
            $this->users->checkCanSignIn($userId);

            return $this->sessions->start($caller, new SessionStart($userId, $input->deviceName));
        });
    }
}
