<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use Orbel\Persistence\Row;
use Orbel\Persistence\Statement;
use Orbel\Persistence\Transaction;
use Orbel\Security\SecondStep;
use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\Secrets;
use Override;
use SensitiveParameter;

/**
 * The application of each user. Step 0 says that it did not serve yet.
 *
 * @internal
 */
final readonly class Authenticators implements SecondStep
{
    private const string FIND = 'SELECT id, secret, last_step FROM authenticators WHERE user_id = ?';

    private const string ADD = 'INSERT INTO authenticators (id, user_id, secret, last_step) VALUES (?, ?, ?, 0)';

    private const string ACCEPT = 'UPDATE authenticators SET last_step = ? WHERE id = ? AND last_step < ?';

    private RecoveryCodes $recoveryCodes;

    public function __construct(private Transaction $transaction, private Secrets $secrets)
    {
        $this->recoveryCodes = new RecoveryCodes($transaction);
    }

    /** Nobody adds an application to this user while the team removes the one from before. */
    public function lock(string $userId): void
    {
        $this->transaction->lock("authenticator {$userId}");
    }

    /** Nobody replaces the one in place without its code (J42). */
    public function add(string $userId, #[SensitiveParameter] string $secret): AuthenticatorId
    {
        $id = AuthenticatorId::new();
        $this->transaction->execute('DELETE FROM authenticators WHERE user_id = ? AND last_step = 0', $userId);

        return $this->transaction->insertOrIgnore(self::ADD, $id, $userId, $this->secrets->encrypt($secret))
            ? $id
            : throw AuthProblem::authenticatorExists();
    }

    /** @return list<string> the new ones, and none from before serves any more */
    public function replaceRecoveryCodes(string $userId): array
    {
        return $this->recoveryCodes->replace($userId);
    }

    public function remove(string $userId): void
    {
        $this->transaction->execute('DELETE FROM authenticators WHERE user_id = ?', $userId);
        $this->recoveryCodes->removeAll($userId);
    }

    #[Override]
    public function isReady(string $userId): bool
    {
        return $this->find($userId)?->integer('last_step') > 0;
    }

    /** A recovery code waits for the application to serve: before that, nobody has to keep these codes. */
    #[Override]
    public function accepts(string $userId, #[SensitiveParameter] string $code): bool
    {
        $authenticator = $this->find($userId);

        return $authenticator !== null && (
            $this->acceptsTotp($authenticator, $code)
            || ($authenticator->integer('last_step') > 0 && $this->recoveryCodes->accept($userId, $code))
        );
    }

    /** Several requests can give the same code at the same time: this line changes once. */
    private function acceptsTotp(Row $authenticator, #[SensitiveParameter] string $code): bool
    {
        $secret = $this->secrets->decrypt($authenticator->text('secret'));
        $digits = (string) preg_replace('/\s/', '', $code);
        $step = Totp::step($secret, $digits, $this->transaction->currentTime()->getTimestamp());

        return $step !== null
            && $this->transaction->execute(self::ACCEPT, $step, $authenticator->text('id'), $step) === 1;
    }

    private function find(string $userId): ?Row
    {
        return $this->transaction->rows(Statement::of(self::FIND, [$userId]))[0] ?? null;
    }
}
