<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\Notifications\Notification;
use Orbel\Notifications\SmsMessage;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\SignIn\Otps\OtpCodes;
use Orbel\SignIn\Otps\Otps;

/** @internal */
final readonly class SmsOtpNotification extends Notification
{
    public function __construct(
        private Transaction $transaction,
        private OtpCodes $codes,
        private string $service,
    ) {}

    public function toSms(Caller $caller, string $otpId): SmsMessage
    {
        return new SmsMessage(
            $this->transaction->run(fn(): ?string => $this->receiverOf($otpId)),
            "Your code for {$this->service} is {$this->codes->codeOf($otpId)}. It works for 10 minutes. "
            . 'Give it to nobody.',
        );
    }

    private function receiverOf(string $otpId): ?string
    {
        $request = new Otps($this->transaction)->find($otpId);

        return $request?->contact === ''
            ? new Phones($this->transaction)->findOf($request->userId)
            : $request?->contact;
    }
}
