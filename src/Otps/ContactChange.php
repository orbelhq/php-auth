<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Closure;
use Orbel\Application\Caller;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\Sessions;

/**
 * What a new email and a new phone share: the code serves once, the sessions end, the old contact is told (J32).
 *
 * @internal
 */
final readonly class ContactChange
{
    public function __construct(
        private Transaction $transaction,
        private OtpCheck $check,
        private Otps $otps,
        private Sessions $sessions,
        private OtpOutbox $outbox,
    ) {}

    /**
     * A refusal of `$replace` leaves the code as it is.
     *
     * @param Closure(string): ?OtpRequest $replace receives the new contact, gives the message for the old one
     */
    public function run(Caller $caller, ReceivedCode $received, Closure $replace): void
    {
        $contact = $this->check->checkOwn($caller, $received);

        $this->transaction->run(function () use ($caller, $received, $replace, $contact): void {
            $this->otps->finish($received->requestId);
            $message = $replace($contact);
            $this->sessions->endAll($caller->id);

            if ($message !== null) {
                $this->outbox->add($caller, $message);
            }
        });
    }
}
