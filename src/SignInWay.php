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
interface SignInWay
{
    /** @return list<Route> */
    public function routes(): array;

    /** @return list<PackageTable> */
    public function tables(): array;

    /** @return list<AccountPart> */
    public function accountParts(Transaction $transaction): array;

    /** @return array<class-string, object> its actions */
    public function objects(AuthServices $services): array;
}
