<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountPart;
use Override;

/**
 * An erased user keeps neither an application nor its recovery codes (J52).
 *
 * @internal
 */
final readonly class AuthenticatorErasure implements AccountPart
{
    public function __construct(private Transaction $transaction) {}

    #[Override]
    public function revokeAll(string $userId): void
    {
        $this->transaction->execute('DELETE FROM authenticators WHERE user_id = ?', $userId);
        new RecoveryCodes($this->transaction)->removeAll($userId);
    }
}
