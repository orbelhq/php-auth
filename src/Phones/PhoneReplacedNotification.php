<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\Notifications\Notification;
use Orbel\Notifications\SmsMessage;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\Otps\Otps;

/** @internal */
final readonly class PhoneReplacedNotification extends Notification
{
    public function __construct(private Transaction $transaction, private string $service) {}

    public function toSms(Caller $caller, string $otpId): SmsMessage
    {
        $old = $this->transaction->run(fn(): ?string => new Otps($this->transaction)->find($otpId)?->contact);

        return new SmsMessage(
            $old,
            "Your account of {$this->service} now has another phone, and this one no longer opens it. "
            . "If you did not ask for this change, tell {$this->service} at once.",
        );
    }
}
