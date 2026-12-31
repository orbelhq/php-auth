<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use DateTimeImmutable;
use Orbel\Persistence\OldRows;
use Orbel\Persistence\Row;
use Orbel\Persistence\Statement\Statement;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountPart;
use Override;

/**
 * The requests to sign that wait for a passkey (J47).
 *
 * @internal
 */
final readonly class PasskeyChallenges implements AccountPart
{
    /** The user of a request to sign in: nobody knows yet who it is. */
    public const string ANYBODY = '';

    private const string LIFETIME = '+5 minutes';

    private const string ADD = 'INSERT INTO passkey_challenges '
        . '(id, challenge, user_id, expires_at) VALUES (?, ?, ?, ?)';

    private const string FIND = 'SELECT challenge FROM passkey_challenges '
        . 'WHERE id = ? AND user_id = ? AND expires_at > ?';

    public function __construct(private Transaction $transaction) {}

    public static function oldRows(): OldRows
    {
        return new OldRows('passkey_challenges', 'id', 'expires_at');
    }

    public static function end(DateTimeImmutable $now): DateTimeImmutable
    {
        return $now->modify(self::LIFETIME);
    }

    public function add(string $challenge, string $userId, DateTimeImmutable $now): PasskeyChallengeId
    {
        $id = PasskeyChallengeId::new();
        $this->transaction->execute(self::ADD, $id, bin2hex($challenge), $userId, self::end($now));

        return $id;
    }

    /**
     * Outside of a transaction, and before the answer is checked: right or wrong, it serves once.
     *
     * @return string the bytes that the passkey must have signed
     */
    public function take(PasskeyChallengeId $id, string $userId, DateTimeImmutable $now): string
    {
        $row = $this->transaction->run(function () use ($id, $userId, $now): ?Row {
            $row = $this->transaction->rows(Statement::of(self::FIND, [$id, $userId, $now]))[0] ?? null;
            $isTaken = $row !== null
                && $this->transaction->execute('DELETE FROM passkey_challenges WHERE id = ?', $id) === 1;

            return $isTaken ? $row : null;
        }) ?? throw new PasskeyRefused('This request is unknown, too old, or served already.');

        return (string) hex2bin($row->text('challenge'));
    }

    #[Override]
    public function revokeAll(string $userId): void
    {
        $this->transaction->execute('DELETE FROM passkey_challenges WHERE user_id = ?', $userId);
    }
}
