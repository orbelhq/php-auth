<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Persistence\Aggregate\Outbox;
use Orbel\Persistence\Row;
use Orbel\Persistence\Statement\Statement;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountPart;
use Orbel\SignIn\AuthProblem;
use Orbel\SignIn\IdTokens\Events\AppleLinkRemoved;
use Override;

/**
 * Which account of ours an account of Google or Apple opens, by its subject and never by its email (J50).
 *
 * @internal
 */
final readonly class AccountLinks implements AccountPart
{
    /** The owner of a link that is removed, and whose token waits for Apple. */
    public const string NOBODY = '';

    private const int MAX_PER_USER = 20;

    private const string FIND = 'SELECT user_id FROM account_links WHERE provider = ? AND subject = ?';

    private const string ADD = 'INSERT INTO account_links (id, provider, subject, user_id, created_at) '
        . 'VALUES (?, ?, ?, ?, ?)';

    private const string KEEP_FOR_APPLE = 'INSERT INTO account_links '
        . '(id, provider, subject, user_id, created_at, client_id, apple_token) VALUES (?, ?, ?, ?, ?, ?, ?)';

    /** Its own identifier replaces the subject: the same person can come back meanwhile. */
    private const string LEAVE = "UPDATE account_links SET user_id = '', subject = id WHERE id = ?";

    public function __construct(private Transaction $transaction, private Outbox $outbox) {}

    /** @return ?string the user, null when nobody linked this account */
    public function findUser(Identity $identity): ?string
    {
        $find = Statement::of(self::FIND, [$identity->provider, $identity->subject]);

        return ($this->transaction->rows($find)[0] ?? null)?->text('user_id');
    }

    public function add(string $userId, Identity $identity): AccountLinkView
    {
        if (count($this->lockedProvidersOf($userId)) >= self::MAX_PER_USER) {
            throw AuthProblem::tooManyAccountLinks();
        }

        $view = new AccountLinkView(
            AccountLinkId::new(),
            $identity->provider->value,
            $this->transaction->currentTime(),
        );
        $values = [$view->id, $identity->provider, $identity->subject, $userId, $view->createdAt];

        return $this->transaction->insertOrIgnore(self::ADD, ...$values)
            ? $view
            : throw AuthProblem::accountAlreadyLinked();
    }

    /**
     * What adds or removes a link of this user at the same moment waits, then sees what is left.
     *
     * @return array<string, string> the provider of each link of this user, by its identifier
     */
    public function lockedProvidersOf(string $userId): array
    {
        $this->transaction->lock("account_links {$userId}");

        return $this->providersOf($userId);
    }

    /** @return array<string, string> the provider of each link of this user, by its identifier */
    public function providersOf(string $userId): array
    {
        $find = Statement::of('SELECT id, provider FROM account_links WHERE user_id = ?', [$userId]);
        $providers = [];

        foreach ($this->transaction->rows($find) as $row) {
            $providers[$row->text('id')] = $row->text('provider');
        }

        return $providers;
    }

    /** @param list<string> $ids */
    public function remove(array $ids): void
    {
        if ($ids === []) {
            return;
        }

        // Every row is locked first: the token of Apple can arrive at the same moment.
        $rows = $this->transaction->rowsForUpdate('SELECT id, apple_token FROM account_links WHERE id IN (?)', $ids);
        $kept = array_filter($rows, static fn(Row $row): bool => !$row->isEmpty('apple_token'));

        foreach ($kept as $row) {
            $this->transaction->execute(self::LEAVE, $row->text('id'));
            $this->tellApple($row->text('id'));
        }

        $this->transaction->execute('DELETE FROM account_links WHERE id IN (?) AND apple_token IS NULL', $ids);
    }

    /**
     * For a link that somebody removed while Apple was giving its token.
     *
     * @param string $token encrypted
     */
    public function keepForApple(string $linkId, string $clientId, string $token): void
    {
        $now = $this->transaction->currentTime();
        $values = [$linkId, IdentityProvider::Apple, $linkId, self::NOBODY, $now, $clientId, $token];
        $this->transaction->execute(self::KEEP_FOR_APPLE, ...$values);
        $this->tellApple($linkId);
    }

    #[Override]
    public function revokeAll(string $userId): void
    {
        $this->remove(array_keys($this->providersOf($userId)));
    }

    private function tellApple(string $linkId): void
    {
        $this->outbox->add("account_links {$linkId}", [new AppleLinkRemoved($linkId)]);
    }
}
