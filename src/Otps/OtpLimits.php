<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;
use Orbel\Security\Limits\Counter;
use Orbel\Security\Limits\Limit;
use Orbel\Security\Limits\PartitionKey;
use Orbel\Security\Limits\Quota;
use Orbel\Security\Limits\TooManyRequests;

/**
 * How many codes leave, for all the addresses that send one together (J27).
 *
 * @internal
 */
final readonly class OtpLimits
{
    private Limit $perIp;

    private Limit $perContactAndIp;

    private Limit $perContact;

    private Limit $perUser;

    public function __construct(private Counter $counter, int $requestsPerIp)
    {
        $this->perIp = Limit::read("{$requestsPerIp} per 15 minutes", [Limit::IP]);
        $this->perContactAndIp = Limit::read('10 per hour', ['contact', Limit::IP]);
        $this->perContact = Limit::read('50 per hour', ['contact']);
        $this->perUser = Limit::read('50 per hour', ['user']);
    }

    /** The limits of this caller come first: what they refuse does not count against the real person. */
    public function count(Caller $caller, string $contact): void
    {
        $ip = PartitionKey::ip($caller->address);
        $receiver = PartitionKey::field($contact);

        $this->refuseExcess($caller, $this->perIp, $ip);
        $this->refuseExcess($caller, $this->perContactAndIp, "{$ip} {$receiver}");
        $this->refuseExcess($caller, $this->perContact, $receiver);
    }

    /**
     * A project can take several emails for the one of the same user. An error would say that this user exists (J26).
     *
     * @return bool whether one more code can leave for this user
     */
    public function countFor(string $user, Caller $caller): bool
    {
        $quota = $this->quota($this->perUser, PartitionKey::field($user), $caller);

        return !$quota->isExceeded();
    }

    private function refuseExcess(Caller $caller, Limit $limit, string $counted): void
    {
        $quota = $this->quota($limit, $counted, $caller);

        if ($quota->isExceeded()) {
            throw new TooManyRequests('Too many codes were asked. Wait, then try again.', $quota->secondsLeft);
        }
    }

    /** @param string $counted of which only the hash is stored */
    private function quota(Limit $limit, string $counted, Caller $caller): Quota
    {
        return $this->counter->count($limit, hash('sha256', "otps {$limit->name} {$counted}"), $caller->now);
    }
}
