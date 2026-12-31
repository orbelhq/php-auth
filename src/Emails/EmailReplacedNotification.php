<?php

declare(strict_types=1);

namespace Orbel\SignIn\Emails;

use Orbel\Application\Caller;
use Orbel\Notifications\EmailMessage;
use Orbel\Notifications\Notification;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\Otps\Otps;

/** @internal */
final readonly class EmailReplacedNotification extends Notification
{
    public function __construct(private Transaction $transaction, private string $service) {}

    public function toEmail(Caller $caller, string $otpId): EmailMessage
    {
        $old = $this->transaction->run(fn(): ?string => new Otps($this->transaction)->find($otpId)?->contact);

        return new EmailMessage($old, "Your email for {$this->service} was changed", <<<TEXT
            Your account of {$this->service} now has another email, and this one no longer opens it.

            If you did not ask for this change, tell {$this->service} at once.
            TEXT);
    }
}
