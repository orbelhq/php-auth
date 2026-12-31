<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\Sessions;
use SensitiveParameter;

/** @internal */
final readonly class AddAccountLink
{
    public function __construct(
        private Transaction $transaction,
        private IdTokenCheck $check,
        private AccountLinks $links,
        private Sessions $sessions,
    ) {}

    public function run(Caller $caller, #[SensitiveParameter] AddAccountLinkInput $input): AccountLinkView
    {
        $identity = $this->check->check($caller, $input->idToken);

        return $this->transaction->run(function () use ($caller, $identity): AccountLinkView {
            $this->check->finish($caller, $identity);
            $this->sessions->refuseEarlierRequest($caller);

            return $this->links->add($caller->id, $identity);
        });
    }
}
