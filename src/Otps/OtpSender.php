<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Closure;
use Orbel\Application\Caller;
use Orbel\Observability\Log;
use Orbel\Persistence\Outbox;
use Orbel\Persistence\Transaction;
use Orbel\SignIn\Otps\Events\OtpRequested;

/** @internal */
final readonly class OtpSender
{
    public function __construct(
        private Transaction $transaction,
        private Otps $otps,
        private OtpLimits $limits,
        private Outbox $outbox,
    ) {}

    /**
     * Outside of a transaction: a refused request counts too.
     *
     * @param string $contact what the caller sent
     * @param Closure(): OtpRequest $find runs with a connection to the database
     */
    public function send(Caller $caller, string $contact, Closure $find): OtpSent
    {
        $this->limits->count($caller, $contact);

        $request = $this->withinItsLimit($caller, $contact, $this->transaction->run($find));

        return $this->transaction->run(function () use ($caller, $request): OtpSent {
            $sent = $this->otps->add($request, $caller->now);
            $this->outbox->add("otps {$sent->id}", [new OtpRequested($sent->id)]);

            return $sent;
        });
    }

    /**
     * An unknown email counts too, so that the answer takes the same time (J26).
     *
     * @return OtpRequest one that sends nothing, once this user received too many codes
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
