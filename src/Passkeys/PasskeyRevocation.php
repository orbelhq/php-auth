<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountPart;
use Override;

/**
 * A new password ends the passkeys: a thief may have added one (J32).
 *
 * @internal
 */
final readonly class PasskeyRevocation implements AccountPart
{
    public function __construct(private Transaction $transaction) {}

    #[Override]
    public function revokeAll(string $userId): void
    {
        $this->transaction->execute('DELETE FROM passkeys WHERE user_id = ?', $userId);
    }
}
