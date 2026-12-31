<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Package\PackageTable;
use Orbel\Persistence\Transaction;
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

    /** @return list<AccountPart> */
    public function accountParts(Transaction $transaction): array
    {
        return [];
    }
}
