<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Persistence\Statement\Statement;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\AuthProblem;

/**
 * The phone of each user, once a code proved it (J33).
 *
 * @internal
 */
final readonly class Phones
{
    public function __construct(private Transaction $transaction) {}

    /** @return string the user, empty when nobody has this phone */
    public function findUser(string $phone): string
    {
        $find = Statement::of('SELECT user_id FROM user_phones WHERE phone = ?', [$phone]);

        return ($this->transaction->rows($find)[0] ?? null)?->text('user_id') ?? '';
    }

    /** @return ?string null when this user has none */
    public function findOf(string $userId): ?string
    {
        $find = Statement::of('SELECT phone FROM user_phones WHERE user_id = ?', [$userId]);

        return ($this->transaction->rows($find)[0] ?? null)?->text('phone');
    }

    /** Several users can prove the same phone at the same time: the first one keeps it. */
    public function replace(string $userId, string $phone): void
    {
        $this->transaction->execute('DELETE FROM user_phones WHERE user_id = ?', $userId);
        $add = 'INSERT INTO user_phones (phone, user_id) VALUES (?, ?)';

        if (!$this->transaction->insertOrIgnore($add, $phone, $userId)) {
            throw AuthProblem::phoneTaken();
        }
    }
}
