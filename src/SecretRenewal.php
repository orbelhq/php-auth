<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Closure;
use Orbel\Persistence\Migration\Renewal;
use Orbel\Persistence\Row;
use Orbel\Persistence\Transaction\Transaction;
use Override;

/**
 * Encrypts the secrets of a table with the first `AUTH_KEY`, so that the other one can go (J44).
 *
 * @internal
 */
final readonly class SecretRenewal implements Renewal
{
    private const int AT_ONCE = 1_000;

    /**
     * @param string $find the secrets after an identifier, in order
     * @param string $change ends with the pairs of `CASE`, then the identifiers
     */
    private function __construct(
        private Transaction $transaction,
        private Secrets $secrets,
        private string $find,
        private string $change,
    ) {}

    public static function ofAuthenticators(Transaction $transaction, Secrets $secrets): self
    {
        return new self(
            $transaction,
            $secrets,
            'SELECT id, secret FROM authenticators WHERE id > ? ORDER BY id LIMIT ?',
            'UPDATE authenticators SET secret = CASE id%s END WHERE id IN (?)',
        );
    }

    public static function ofAppleTokens(Transaction $transaction, Secrets $secrets): self
    {
        return new self(
            $transaction,
            $secrets,
            'SELECT id, apple_token AS secret FROM account_links WHERE id > ? AND apple_token IS NOT NULL '
            . 'ORDER BY id LIMIT ?',
            'UPDATE account_links SET apple_token = CASE id%s END WHERE id IN (?)',
        );
    }

    #[Override]
    public function run(): void
    {
        // First without a change: when one is lost, the servers that still have the old key go on.
        $this->eachBatch($this->renewed(...));
        $this->eachBatch(function (array $rows): void {
            $this->store($this->renewed($rows));
        });
    }

    /** @param Closure(list<Row>): mixed $work */
    private function eachBatch(Closure $work): void
    {
        $last = '';

        do {
            $last = $this->transaction->run(function () use ($last, $work): ?string {
                $rows = $this->transaction->rowsForUpdate($this->find, $last, self::AT_ONCE);
                $work($rows);

                return array_last($rows)?->text('id');
            });
        } while ($last !== null);
    }

    /**
     * @param list<Row> $rows
     * @return array<string, string> the secrets that change, by identifier
     */
    private function renewed(array $rows): array
    {
        $changed = [];

        foreach ($rows as $row) {
            $renewed = $this->secrets->renew($row->text('secret'));

            if ($renewed !== $row->text('secret')) {
                $changed[$row->text('id')] = $renewed;
            }
        }

        return $changed;
    }

    /** @param array<string, string> $secrets by identifier */
    private function store(array $secrets): void
    {
        if ($secrets === []) {
            return;
        }

        $whens = str_repeat(' WHEN ? THEN ?', count($secrets));
        $pairs = array_map(null, array_keys($secrets), $secrets);
        $this->transaction->execute(
            sprintf($this->change, $whens),
            ...array_merge(...$pairs),
            ...[array_keys($secrets)],
        );
    }
}
