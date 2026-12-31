<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\Limits\Limit;
use Orbel\Security\Limits\Quota;
use Orbel\Security\Limits\SqlCounter;
use Orbel\Security\Limits\TooManyRequests;
use Orbel\SignIn\Otps\OtpRequest;

/**
 * What the codes by SMS can cost in a day, even when a stranger asks for them from everywhere (J28).
 *
 * @internal
 */
final readonly class SmsPerDay
{
    private Limit $limit;

    /** The database counts, because Redis can forget. */
    private SqlCounter $counter;

    public function __construct(Transaction $transaction, int $number)
    {
        $this->limit = Limit::read("{$number} per day", ['project']);
        $this->counter = new SqlCounter($transaction);
    }

    /** Only an SMS that leaves counts for this day, and an unknown phone does the same work (J26). */
    public function count(Caller $caller, OtpRequest $request): void
    {
        $counted = $request->hasReceiver() ? 'sms' : 'no sms';

        self::refuseExcess($this->counter->look($this->limit, self::key('sms'), $caller->now));
        $quota = $this->counter->count($this->limit, self::key($counted), $caller->now);

        if ($counted === 'sms') {
            self::refuseExcess($quota);
        }
    }

    private static function refuseExcess(Quota $quota): void
    {
        if ($quota->isExceeded()) {
            throw new TooManyRequests('No more codes leave by SMS today. Sign in another way.', $quota->secondsLeft);
        }
    }

    private static function key(string $counted): string
    {
        return hash('sha256', "{$counted} per day");
    }
}
