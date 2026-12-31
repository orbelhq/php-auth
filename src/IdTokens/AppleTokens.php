<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Http\Client\ServiceFailed;
use Orbel\Http\Client\ServiceUnavailable;
use Orbel\Observability\Log;
use Orbel\Persistence\Statement\Statement;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\Secrets;
use RuntimeException;
use SensitiveParameter;

/**
 * What tells Apple, later, that a person left (J52).
 *
 * @internal
 */
final readonly class AppleTokens
{
    private const string FIND_WITHOUT = 'SELECT id FROM account_links '
        . 'WHERE provider = ? AND subject = ? AND apple_token IS NULL';

    private const string KEEP = 'UPDATE account_links SET apple_token = ?, client_id = ? '
        . 'WHERE id = ? AND apple_token IS NULL';

    private const string FIND_REMOVED = 'SELECT apple_token, client_id FROM account_links WHERE id = ? AND user_id = ?';

    /** @param ?AppleApi $apple null on the machine of a developer who has no key of Apple */
    public function __construct(
        private Transaction $transaction,
        private Secrets $secrets,
        private AccountLinks $links,
        private ?AppleApi $apple,
    ) {}

    /** Outside of a transaction. The person is signed in, whatever Apple answers: the next sign in asks again. */
    public function ask(Identity $identity, #[SensitiveParameter] string $code): void
    {
        $linkId = $code === '' || $this->apple === null ? null : $this->linkWithout($identity);

        if ($linkId === null) {
            return;
        }

        try {
            $token = $this->apple->tokenFor($code, $identity->clientId);
        } catch (ServiceFailed|ServiceUnavailable $error) {
            Log::exception($error);

            return;
        }

        $this->keep($linkId, $this->secrets->encrypt($token), $identity->clientId);
    }

    /** In the background. Tried again until Apple knows. */
    public function revoke(string $linkId): void
    {
        $find = Statement::of(self::FIND_REMOVED, [$linkId, AccountLinks::NOBODY]);
        $row = $this->transaction->run(fn(): array => $this->transaction->rows($find))[0] ?? null;

        if ($row === null) {
            return;
        }

        $apple = $this->apple ?? throw new RuntimeException(
            'APPLE_TEAM_ID, APPLE_KEY_ID and APPLE_PRIVATE_KEY are missing, and Apple waits to know who left (J52).',
        );
        $apple->revoke($this->secrets->decrypt($row->text('apple_token')), $row->text('client_id'));
        $this->transaction->run(
            fn(): int => $this->transaction->execute('DELETE FROM account_links WHERE id = ?', $linkId),
        );
    }

    private function linkWithout(Identity $identity): ?string
    {
        $find = Statement::of(self::FIND_WITHOUT, [$identity->provider, $identity->subject]);
        $rows = $this->transaction->run(fn(): array => $this->transaction->rows($find));

        return ($rows[0] ?? null)?->text('id');
    }

    private function keep(string $linkId, string $encrypted, string $clientId): void
    {
        $this->transaction->run(function () use ($linkId, $encrypted, $clientId): void {
            $isKept = $this->transaction->execute(self::KEEP, $encrypted, $clientId, $linkId) === 1;

            if (!$isKept && !$this->exists($linkId)) {
                $this->links->keepForApple($linkId, $clientId, $encrypted);
            }
        });
    }

    private function exists(string $linkId): bool
    {
        $find = Statement::of('SELECT id FROM account_links WHERE id = ?', [$linkId]);

        return $this->transaction->rows($find) !== [];
    }
}
