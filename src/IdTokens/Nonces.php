<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use DateTimeImmutable;
use Orbel\Persistence\OldRows;
use Orbel\Persistence\Transaction\Transaction;
use SensitiveParameter;

/**
 * What the next token must repeat. Only its hash is kept.
 *
 * @internal
 */
final readonly class Nonces
{
    private const int BYTES = 32;

    private const string LIFETIME = '+10 minutes';

    private const string ADD = 'INSERT INTO id_token_nonces (id, expires_at) VALUES (?, ?)';

    private const string TAKE = 'DELETE FROM id_token_nonces WHERE id = ? AND expires_at > ?';

    public function __construct(private Transaction $transaction) {}

    public static function oldRows(): OldRows
    {
        return new OldRows('id_token_nonces', 'id', 'expires_at');
    }

    public function add(DateTimeImmutable $now): NewNonce
    {
        $nonce = bin2hex(random_bytes(self::BYTES));
        $end = $now->modify(self::LIFETIME);
        $id = self::idOf($nonce);
        $this->transaction->execute(self::ADD, $id, $end);

        return new NewNonce($id, $nonce, $end);
    }

    public function take(#[SensitiveParameter] string $nonce, DateTimeImmutable $now): bool
    {
        return $this->transaction->execute(self::TAKE, self::idOf($nonce), $now) === 1;
    }

    private static function idOf(#[SensitiveParameter] string $nonce): NonceId
    {
        return new NonceId(hash('sha256', $nonce));
    }
}
