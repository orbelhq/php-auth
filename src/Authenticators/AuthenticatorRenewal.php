<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use Closure;
use Orbel\Persistence\Migration\Renewal;
use Orbel\Persistence\Row;
use Orbel\Persistence\Transaction;
use Orbel\SignIn\Secrets;
use Override;

/**
 * Encrypts the secrets of the applications with the new `AUTH_KEY`, so that the old one can go (J44).
 *
 * @internal
 */
final readonly class AuthenticatorRenewal implements Renewal
{
    private const int AT_ONCE = 1_000;

    private const string FIND = 'SELECT id, secret FROM authenticators WHERE id > ? ORDER BY id LIMIT ' . self::AT_ONCE;

    public function __construct(private Transaction $transaction, private Secrets $secrets) {}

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
                $rows = $this->transaction->rowsForUpdate(self::FIND, $last);
                $work($rows);

                return array_last($rows)?->text('id');
            });
        } while ($last !== null);
    }

    /**
     * @param list<Row> $rows
     * @return array<string, string> the secrets that change, by authenticator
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

    /** @param array<string, string> $secrets by authenticator */
    private function store(array $secrets): void
    {
        if ($secrets === []) {
            return;
        }

        $whens = str_repeat(' WHEN ? THEN ?', count($secrets));
        $pairs = array_map(null, array_keys($secrets), $secrets);
        $this->transaction->execute(
            "UPDATE authenticators SET secret = CASE id{$whens} END WHERE id IN (?)",
            ...array_merge(...$pairs),
            ...[array_keys($secrets)],
        );
    }
}
