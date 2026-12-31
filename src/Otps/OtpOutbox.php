<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use Orbel\Application\Caller;
use Orbel\Persistence\Aggregate\Outbox;
use Orbel\SignIn\Otps\Events\EmailReplaced;
use Orbel\SignIn\Otps\Events\OtpRequested;
use Orbel\SignIn\Otps\Events\PhoneReplaced;
use Orbel\SignIn\Otps\Events\SmsOtpRequested;

/**
 * Keeps a request with the event that sends its message, in the transaction of the caller.
 *
 * @internal
 */
final readonly class OtpOutbox
{
    public function __construct(private Otps $otps, private Outbox $outbox) {}

    public function add(Caller $caller, OtpRequest $request): OtpSent
    {
        $sent = $this->otps->add($request, $caller->now);
        $this->outbox->add("otps {$sent->id}", [self::event($request->purpose, $sent->id)]);

        return $sent;
    }

    private static function event(OtpPurpose $purpose, string $id): object
    {
        return match ($purpose) {
            OtpPurpose::SignIn, OtpPurpose::NewPassword, OtpPurpose::NewEmail => new OtpRequested($id),
            OtpPurpose::SignInBySms, OtpPurpose::NewPhone => new SmsOtpRequested($id),
            OtpPurpose::EmailReplaced => new EmailReplaced($id),
            OtpPurpose::PhoneReplaced => new PhoneReplaced($id),
        };
    }
}
