<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Closure;
use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\Persistence\Transaction\Transaction;

/** @internal */
final readonly class OtpSender
{
    public function __construct(
        private Transaction $transaction,
        private OtpLimits $limits,
        private OtpOutbox $outbox,
    ) {}

    /**
     * Outside of a transaction: a refused request counts too.
     *
     * @param string $contact what the caller sent
     * @param Closure(): OtpRequest $find runs with a connection to the database
     */
    public function send(Caller $caller, string $contact, Closure $find): OtpSent
    {
        return $this->record($caller, $this->findWithinLimits($caller, $contact, $find));
    }

    /**
     * What comes before `record()`.
     *
     * @param Closure(): OtpRequest $find
     * @return OtpRequest one that sends nothing, once this user received too many codes
     */
    public function findWithinLimits(Caller $caller, string $contact, Closure $find): OtpRequest
    {
        $this->limits->count($caller, $contact);

        return $this->withinItsLimit($caller, $contact, $this->transaction->run($find));
    }

    public function record(Caller $caller, OtpRequest $request): OtpSent
    {
        return $this->transaction->run(fn(): OtpSent => $this->outbox->add($caller, $request));
    }

    /**
     * An unknown email counts too, so that the answer takes the same time (J26).
     */
    private function withinItsLimit(Caller $caller, string $contact, OtpRequest $request): OtpRequest
    {
        if ($this->limits->countFor($request->userId === '' ? $contact : $request->userId, $caller)) {
            return $request;
        }

        Log::warn('excess_rate_limit_exceeded', 'A user received too many codes', [
            'user.id' => $request->userId,
            'client.address' => $caller->address,
        ]);

        return new OtpRequest($request->purpose, '');
    }
}
