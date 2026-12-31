<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction;
use Orbel\SignIn\AuthProblem;

/** @internal */
final readonly class RemoveAccountLink
{
    public function __construct(
        private Transaction $transaction,
        private AccountLinks $links,
        private OtherSignIns $others,
    ) {}

    /** Two removals can come together: the second one waits, then sees what is left. */
    public function run(Caller $caller, AccountLinkId $linkId): void
    {
        $this->transaction->lock("account links {$caller->id}");
        $providers = $this->links->providersOf($caller->id);

        if (!isset($providers[$linkId->value])) {
            throw AuthProblem::accountLinkNotFound();
        }

        unset($providers[$linkId->value]);

        if (!$this->others->canOpen($caller->id, array_values($providers))) {
            throw AuthProblem::lastSignInMethod();
        }

        $this->links->remove([$linkId->value]);
    }
}
