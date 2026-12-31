<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use Orbel\Persistence\Transaction\Transaction;
use SensitiveParameter;

/**
 * For a user who lost the phone: each code serves once.
 *
 * @internal
 */
final readonly class RecoveryCodes
{
    private const int CODES = 10;

    private const string ADD = 'INSERT INTO recovery_codes (code_hash, user_id) VALUES ';

    public function __construct(private Transaction $transaction) {}

    /** @return list<RecoveryCode> the new ones */
    public function replace(string $userId): array
    {
        $codes = array_map(static fn(): RecoveryCode => RecoveryCode::random(), range(1, self::CODES));
        $rows = array_map(
            static fn(RecoveryCode $code): array => [self::hash($userId, $code->value), $userId],
            $codes,
        );

        $this->removeAll($userId);
        $places = implode(', ', array_fill(0, self::CODES, '(?, ?)'));
        $this->transaction->execute(self::ADD . $places, ...array_merge(...$rows));

        return $codes;
    }

    public function accept(string $userId, #[SensitiveParameter] string $code): bool
    {
        $remove = 'DELETE FROM recovery_codes WHERE code_hash = ?';

        return $this->transaction->execute($remove, self::hash($userId, $code)) === 1;
    }

    public function removeAll(string $userId): void
    {
        $this->transaction->execute('DELETE FROM recovery_codes WHERE user_id = ?', $userId);
    }

    /** As the user types it: the case, the hyphens and the spaces do not count. */
    private static function hash(string $userId, #[SensitiveParameter] string $code): string
    {
        $typed = preg_replace('/[^0-9a-f]/', '', strtolower($code));

        return hash('sha256', "{$userId} {$typed}");
    }
}
