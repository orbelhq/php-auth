<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Closure;
use Orbel\Application\Caller;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\OtpSender;
use Orbel\SignIn\Otps\OtpSent;

/** @internal */
final readonly class SmsOtpSender
{
    public function __construct(
        private OtpSender $sender,
        private Countries $countries,
        private SmsPerDay $perDay,
    ) {}

    /**
     * Outside of a transaction: a refused request counts too.
     *
     * @param Closure(string): OtpRequest $find receives the phone, always written in the same way
     */
    public function send(Caller $caller, string $written, Closure $find): OtpSent
    {
        $phone = $this->countries->read($written);
        $request = $this->sender->findWithinLimits($caller, $phone, static fn(): OtpRequest => $find($phone));
        $this->perDay->count($caller, $request);

        return $this->sender->record($caller, $request);
    }
}
