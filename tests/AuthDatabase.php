<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

use Orbel\Clock\SystemClock;
use Orbel\Observability\Metrics\Metrics;
use Orbel\Persistence\Connection\Connection;
use Orbel\Persistence\Connection\DatabaseUrl;
use Orbel\Persistence\Connection\ReadSide;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\AccountParts;
use Orbel\Security\Session\ChosenSessionStore;
use Orbel\Security\Session\SessionFactory;
use Orbel\Security\Session\SessionLimits;
use Orbel\Security\Sessions;
use Orbel\SignIn\Otps\Otps;

/** Another connection to the database of a project, for what happens between two steps of a request. */
final readonly class AuthDatabase
{
    public Transaction $transaction;

    private ReadSide $reads;

    public function __construct(AuthProject $project)
    {
        $connection = new Connection(
            DatabaseUrl::engine('DATABASE_URL', $project->database, []),
            Metrics::ofTheProgram(),
        );
        $this->transaction = new Transaction($connection);
        $this->reads = new ReadSide($connection, $connection, $this->transaction);
    }

    public function otps(): Otps
    {
        return new Otps($this->transaction);
    }

    /** @param class-string $action the one that receives them */
    public function sessionsFor(string $action): Sessions
    {
        $store = new ChosenSessionStore($this->transaction, $this->reads, 'database');
        $limits = new SessionLimits(days: 30, perUser: 10);
        $factory = new SessionFactory(
            $this->transaction,
            $this->reads,
            new SystemClock(),
            $limits,
            $store,
            null,
            null,
        );

        return $factory->sessionsFor($action, new ForgivingUsers(), new AccountParts());
    }
}
