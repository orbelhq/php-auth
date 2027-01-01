<?php

declare(strict_types=1);

namespace Orbel\SignIn\Pins;

use Orbel\Persistence\Row;
use Orbel\Persistence\Statement\Statement;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\AuthProblem;
use SensitiveParameter;

/**
 * One PIN for each device. Without the key that the device keeps, a stolen database gives none of them (J29).
 *
 * @internal
 */
final readonly class Pins
{
    private const int MAX_ERRORS = 5;

    private const int BYTES_OF_A_KEY = 32;

    private const string ADD = 'INSERT INTO pins (id, key_hash, user_id, pin_hash, errors, was_mfa_asked) '
        . 'VALUES (?, ?, ?, ?, 0, ?)';

    private const string COUNT = 'UPDATE pins SET errors = errors + 1 WHERE key_hash = ? AND errors < '
        . self::MAX_ERRORS . ' AND was_mfa_asked >= ?';

    private const string ERASE = 'DELETE FROM pins WHERE key_hash = ? AND errors >= ' . self::MAX_ERRORS;

    /** @param bool $isMfaAsked a PIN from before the MFA does not serve any more (J45) */
    public function __construct(private Transaction $transaction, private bool $isMfaAsked) {}

    /** Inside of a transaction. */
    public function add(string $userId, #[SensitiveParameter] string $digits): NewPin
    {
        $id = PinId::new();
        $deviceKey = bin2hex(random_bytes(self::BYTES_OF_A_KEY));
        $hash = self::hash($deviceKey, $digits);
        $this->transaction->execute(self::ADD, $id, self::hashOfKey($deviceKey), $userId, $hash, $this->isMfaAsked);

        return new NewPin($id, $deviceKey);
    }

    /**
     * Outside of a transaction, and an error until the PIN is right: many tries at the same time all count.
     *
     * @return string the user, empty when the PIN is wrong
     */
    public function try(#[SensitiveParameter] string $deviceKey, #[SensitiveParameter] string $digits): string
    {
        $row = $this->transaction->run(fn(): ?Row => $this->countError($deviceKey));

        if ($row !== null && hash_equals($row->text('pin_hash'), self::hash($deviceKey, $digits))) {
            $this->transaction->run(fn(): bool => $this->forgetErrors($deviceKey));

            return $row->text('user_id');
        }

        $this->transaction->run(fn(): int => $this->transaction->execute(self::ERASE, self::hashOfKey($deviceKey)));

        return '';
    }

    private function countError(#[SensitiveParameter] string $deviceKey): ?Row
    {
        $key = self::hashOfKey($deviceKey);

        if ($this->transaction->execute(self::COUNT, $key, $this->isMfaAsked) === 0) {
            return null;
        }

        $find = Statement::of('SELECT user_id, pin_hash FROM pins WHERE key_hash = ?', [$key]);

        return $this->transaction->rows($find)[0] ?? null;
    }

    /** Inside of the transaction that opens the session: nothing opens when somebody removed this PIN meanwhile. */
    public function accept(#[SensitiveParameter] string $deviceKey): void
    {
        if (!$this->forgetErrors($deviceKey)) {
            throw AuthProblem::wrongPin();
        }
    }

    /** @return bool false when this PIN is not there any more */
    private function forgetErrors(#[SensitiveParameter] string $deviceKey): bool
    {
        $forget = 'UPDATE pins SET errors = 0 WHERE key_hash = ?';

        return $this->transaction->execute($forget, self::hashOfKey($deviceKey)) === 1;
    }

    public function remove(PinId $id, string $userId): void
    {
        if ($this->transaction->execute('DELETE FROM pins WHERE id = ? AND user_id = ?', $id, $userId) === 0) {
            throw AuthProblem::pinNotFound();
        }
    }

    private static function hash(#[SensitiveParameter] string $deviceKey, #[SensitiveParameter] string $digits): string
    {
        return hash_hmac('sha256', $digits, $deviceKey);
    }

    private static function hashOfKey(#[SensitiveParameter] string $deviceKey): string
    {
        return hash('sha256', $deviceKey);
    }
}
