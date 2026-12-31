<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Persistence\Row;
use Orbel\Persistence\Source;
use Orbel\Persistence\Statement\Statement;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\AuthProblem;

/**
 * The passkeys of each user. Their secret key never leaves the device: a stolen database opens nothing.
 *
 * @internal
 */
final readonly class Passkeys
{
    private const int MAX_PER_USER = 20;

    private const string ADD = 'INSERT INTO passkeys '
        . '(id, credential_hash, user_id, name, record, created_at, was_mfa_asked) VALUES (?, ?, ?, ?, ?, ?, ?)';

    private const string FIND = 'SELECT id, user_id, record FROM passkeys '
        . 'WHERE credential_hash = ? AND was_mfa_asked >= ?';

    private const string LIST = 'SELECT id, name, created_at, last_used_at FROM passkeys '
        . 'WHERE user_id = ? ORDER BY created_at, id';

    /** @param bool $isMfaAsked a passkey from before the MFA does not replace the second proof (J45) */
    public function __construct(
        private Transaction $transaction,
        private Source $reads,
        private bool $isMfaAsked,
        private bool $isExempted,
    ) {}

    /** In a transaction. The passkeys that arrive together wait for each other: none goes beyond the maximum. */
    public function add(string $userId, string $name, NewCredential $credential): PasskeyView
    {
        $this->transaction->lock("passkeys {$userId}");
        $this->checkRoom($userId);
        $view = new PasskeyView(PasskeyId::new(), $name, $this->transaction->currentTime(), null);
        $isNew = $this->transaction->insertOrIgnore(
            self::ADD,
            $view->id,
            $credential->hash,
            $userId,
            $name,
            $credential->record,
            $view->createdAt,
            $this->isMfaAsked,
        );

        return $isNew ? $view : throw AuthProblem::passkeyExists();
    }

    public function checkRoom(string $userId): void
    {
        $find = Statement::of('SELECT id FROM passkeys WHERE user_id = ?', [$userId]);

        if (count($this->transaction->rows($find)) >= self::MAX_PER_USER) {
            throw AuthProblem::tooManyPasskeys();
        }
    }

    public function find(string $credentialHash): KeptPasskey
    {
        $find = Statement::of(self::FIND, [$credentialHash, $this->isExempted]);
        $row = $this->reads->rows($find)[0] ?? throw new PasskeyRefused('Nobody added this passkey.');

        return new KeptPasskey($row->text('id'), $row->text('user_id'), $row->text('record'));
    }

    /** @return list<string> the records of the ones that can sign in */
    public function recordsOf(string $userId): array
    {
        $find = 'SELECT record FROM passkeys WHERE user_id = ? AND was_mfa_asked >= ?';
        $rows = $this->reads->rows(Statement::of($find, [$userId, $this->isExempted]));

        return array_map(static fn(Row $row): string => $row->text('record'), $rows);
    }

    /** @return list<PasskeyView> */
    public function listOf(string $userId): array
    {
        return array_map(static fn(Row $row): PasskeyView => new PasskeyView(
            new PasskeyId($row->text('id')),
            $row->text('name'),
            $row->time('created_at'),
            $row->isEmpty('last_used_at') ? null : $row->time('last_used_at'),
        ), $this->reads->rows(Statement::of(self::LIST, [$userId])));
    }

    /** Inside of the transaction that opens the session. Refuses a passkey removed or used meanwhile. */
    public function noteUse(PasskeyUse $use): void
    {
        $note = 'UPDATE passkeys SET record = ?, last_used_at = ? WHERE id = ? AND record = ?';
        $now = $this->transaction->currentTime();
        $known = $use->passkey;

        if ($this->transaction->execute($note, $use->newRecord, $now, $known->id, $known->record) === 0) {
            throw AuthProblem::wrongPasskey();
        }
    }

    public function remove(PasskeyId $id, string $userId): void
    {
        if ($this->transaction->execute('DELETE FROM passkeys WHERE id = ? AND user_id = ?', $id, $userId) === 0) {
            throw AuthProblem::passkeyNotFound();
        }
    }
}
