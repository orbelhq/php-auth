<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Persistence\Row;
use Orbel\Persistence\Statement\Statement;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountPart;
use Override;

/**
 * What a way to sign in still keeps of a user after its line left `SignInMethods.php` (J52).
 *
 * @internal
 */
final readonly class FormerWays implements AccountPart
{
    private const array ERASE = [
        'account_links' => 'DELETE FROM account_links WHERE user_id = ?',
        'authenticators' => 'DELETE FROM authenticators WHERE user_id = ?',
        'passkey_challenges' => 'DELETE FROM passkey_challenges WHERE user_id = ?',
        'passkeys' => 'DELETE FROM passkeys WHERE user_id = ?',
        'pins' => 'DELETE FROM pins WHERE user_id = ?',
        'recovery_codes' => 'DELETE FROM recovery_codes WHERE user_id = ?',
        'user_phones' => 'DELETE FROM user_phones WHERE user_id = ?',
    ];

    public function __construct(private Transaction $transaction) {}

    #[Override]
    public function revokeAll(string $userId): void
    {
        $there = array_intersect($this->transaction->tableNames(), $this->created());

        foreach (array_intersect_key(self::ERASE, array_flip($there)) as $erase) {
            $this->transaction->execute($erase, $userId);
        }
    }

    /** @return list<string> the tables that the migrations created, for one database or for the three (D14) */
    private function created(): array
    {
        return array_map(
            static fn(Row $file): string => (string) preg_replace('/\A.*_create_|\..*/', '', $file->text('name')),
            $this->transaction->rows(Statement::of('SELECT name FROM migrations', [])),
        );
    }
}
