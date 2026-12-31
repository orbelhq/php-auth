<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Composition\Package\PackageTable;
use Orbel\Persistence\Aggregate\Outbox;
use Orbel\Persistence\Migration\Renewal;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Routing\Route;
use Orbel\Security\AccountPart;

/**
 * What one line of `SignInMethods.php` brings to a project. Without this line, the project has none of it (J20).
 *
 * @internal
 */
abstract class SignInWay
{
    /** @return list<Route> */
    abstract public function routes(): array;

    /** @return array<class-string, object> its actions */
    abstract public function objects(AuthServices $services): array;

    /** @return list<PackageTable> */
    public function tables(): array
    {
        return [];
    }

    /** @return list<class-string> what its actions record */
    public function events(): array
    {
        return [];
    }

    /** Writes `Listen::to(…)` for each of these events. */
    public function listen(): void {}

    /** @param list<Route> $routes all the ones of the project. It refuses a project where this line cannot serve. */
    public function checkRoutes(array $routes): void {}

    /** @return list<AccountPart> what ends with the sessions */
    public function accountParts(Transaction $transaction): array
    {
        return [];
    }

    /** @return list<AccountPart> what stays after a new email, and not after a new password (J32) */
    public function endedByNewPassword(Transaction $transaction, Outbox $outbox): array
    {
        return [];
    }

    /** @return list<AccountPart> what only leaves with the user */
    public function endedByErasure(Transaction $transaction): array
    {
        return [];
    }

    /** @return list<Renewal> */
    public function renewals(Transaction $transaction, Secrets $secrets): array
    {
        return [];
    }
}
