<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;
use Orbel\Notifications\EmailMessage;
use Orbel\Notifications\Notification;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\UserProvider;

/** @internal */
final readonly class OtpNotification extends Notification
{
    public function __construct(
        private Transaction $transaction,
        private OtpCodes $codes,
        private UserProvider $users,
        private string $service,
    ) {}

    public function toEmail(Caller $caller, string $otpId): EmailMessage
    {
        $text = <<<TEXT
            Your code for {$this->service} is {$this->codes->codeOf($otpId)}. It works for 10 minutes.

            Give it to nobody, not even to somebody who says they work for {$this->service}.
            If you did not ask for it, you can ignore this message.
            TEXT;

        return new EmailMessage($this->receiverOf($otpId), "Your code for {$this->service}", $text);
    }

    /** In a transaction, because the class of the project can use its repository. */
    private function receiverOf(string $otpId): ?string
    {
        return $this->transaction->run(function () use ($otpId): ?string {
            $request = new Otps($this->transaction)->find($otpId);

            return $request?->hasReceiver() === true ? $this->emailFor($request) : null;
        });
    }

    /** The one of the account, never the one that was typed: two that look the same can be different (J26). */
    private function emailFor(OtpRequest $request): ?string
    {
        return $request->contact === '' ? $this->users->getEmail($request->userId) : $request->contact;
    }
}
