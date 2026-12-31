<?php

declare(strict_types=1);

namespace Orbel\SignIn\Pins;

use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountPart;
use Override;

/**
 * The PINs of a user end with the sessions (J32).
 *
 * @internal
 */
final readonly class PinRevocation implements AccountPart
{
    public function __construct(private Transaction $transaction) {}

    #[Override]
    public function revokeAll(string $userId): void
    {
        $this->transaction->execute('DELETE FROM pins WHERE user_id = ?', $userId);
    }
}
