<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use DateTimeImmutable;
use Orbel\Persistence\OldRows;
use Orbel\Persistence\Row;
use Orbel\Persistence\Statement\Statement;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountPart;
use Orbel\SignIn\AuthProblem;
use Override;

/**
 * The requests of a code. The code itself is written nowhere (J25).
 *
 * @internal
 */
final readonly class Otps implements AccountPart
{
    private const string TIME = '+10 minutes';

    private const string TIME_OF_A_MESSAGE = '+3 days';

    private const int TRIES = 5;

    private const int BYTES_OF_AN_ID = 16;

    private const string ADD = 'INSERT INTO otps (id, purpose, user_id, contact, tries, expires_at) '
        . 'VALUES (?, ?, ?, ?, 0, ?)';

    private const string COUNT = 'UPDATE otps SET tries = tries + 1 '
        . 'WHERE id = ? AND purpose = ? AND expires_at > ? AND tries < ' . self::TRIES;

    public function __construct(private Transaction $transaction) {}

    public static function oldRows(): OldRows
    {
        return new OldRows('otps', 'id', 'expires_at');
    }

    public function add(OtpRequest $request, DateTimeImmutable $now): OtpSent
    {
        $end = $now->modify($request->purpose->hasACode() ? self::TIME : self::TIME_OF_A_MESSAGE);
        $id = bin2hex(random_bytes(self::BYTES_OF_AN_ID));
        $this->transaction->execute(
            self::ADD,
            $id,
            $request->purpose,
            $request->userId,
            $request->contact,
            $end,
        );

        return new OtpSent($id, $end);
    }

    public function find(string $id): ?OtpRequest
    {
        $rows = $this->transaction->rows(
            Statement::of('SELECT purpose, user_id, contact FROM otps WHERE id = ?', [$id]),
        );

        return $rows === [] ? null : self::request($rows[0]);
    }

    /**
     * Outside of a transaction, and before the code is compared: many tries at the same time all count (J23).
     *
     * @return ?OtpRequest null when no code can answer this request any more
     */
    public function countTry(ReceivedCode $received, DateTimeImmutable $now): ?OtpRequest
    {
        return $this->transaction->run(function () use ($received, $now): ?OtpRequest {
            $id = $received->requestId;
            $isCounted = $this->transaction->execute(self::COUNT, $id, $received->purpose, $now) === 1;

            return $isCounted ? $this->find($id) : null;
        });
    }

    /** The other codes of a new account end with its sessions, as the ones of any user (J32). */
    public function giveTo(string $userId, OtpRequest $request): void
    {
        $give = "UPDATE otps SET user_id = ? WHERE purpose = ? AND contact = ? AND user_id = ''";
        $this->transaction->execute($give, $userId, $request->purpose, $request->contact);
    }

    /** Inside of the transaction that does what the code is for: it serves once. */
    public function finish(string $id): void
    {
        if ($this->transaction->execute('DELETE FROM otps WHERE id = ?', $id) === 0) {
            throw AuthProblem::wrongCode();
        }
    }

    #[Override]
    public function revokeAll(string $userId): void
    {
        $this->transaction->execute('DELETE FROM otps WHERE user_id = ?', $userId);
    }

    private static function request(Row $row): OtpRequest
    {
        return new OtpRequest(
            OtpPurpose::from($row->text('purpose')),
            $row->text('user_id'),
            $row->text('contact'),
        );
    }
}
