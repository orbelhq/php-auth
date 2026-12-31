<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\Sessions;
use SensitiveParameter;

/** @internal */
final readonly class AddPasskey
{
    public function __construct(
        private Transaction $transaction,
        private PasskeyCheck $check,
        private Passkeys $passkeys,
        private Sessions $sessions,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] AddPasskeyInput $input): PasskeyView
    {
        $credential = $this->check->checkNew($caller, $input);

        return $this->transaction->run(function () use ($caller, $input, $credential): PasskeyView {
            $this->sessions->refuseEarlierRequest($caller);

            return $this->passkeys->add($caller->id, $input->name, $credential);
        });
    }
}
