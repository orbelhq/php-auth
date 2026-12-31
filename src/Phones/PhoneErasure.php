<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountPart;
use Override;

/**
 * The phone of an erased user (J52).
 *
 * @internal
 */
final readonly class PhoneErasure implements AccountPart
{
    public function __construct(private Transaction $transaction) {}

    #[Override]
    public function revokeAll(string $userId): void
    {
        $this->transaction->execute('DELETE FROM user_phones WHERE user_id = ?', $userId);
    }
}
