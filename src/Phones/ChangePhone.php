<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\Security\Limits\Limit;
use Orbel\Security\Limits\SqlCounter;
use Orbel\Security\Limits\TooManyRequests;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;
use Orbel\SignIn\Otps\OtpSent;

/**
 * Sends to the new phone the code that `ConfirmPhone` asks.
 *
 * @internal
 */
final readonly class ChangePhone
{
    private Limit $limit;

    /** @param SqlCounter $counter the database counts, because Redis can forget */
    public function __construct(private SmsOtpSender $sender, private SqlCounter $counter)
    {
        $this->limit = Limit::read('10 per day', ['user']);
    }

    /** That somebody has it already is only said once the code comes back (J26). */
    public function run(Caller $caller, ChangePhoneInput $input): OtpSent
    {
        $this->refuseExcess($caller);

        return $this->sender->send($caller, $input->phone, static fn(string $phone): OtpRequest => new OtpRequest(
            OtpPurpose::NewPhone,
            $caller->id,
            $phone,
        ));
    }

    /** Without it, one user could take all the SMS that the project sends in a day (J28). */
    private function refuseExcess(Caller $caller): void
    {
        $quota = $this->counter->count($this->limit, hash('sha256', "phone changes {$caller->id}"), $caller->now);

        if ($quota->isExceeded()) {
            throw new TooManyRequests('Too many changes of phone today. Try again tomorrow.', $quota->secondsLeft);
        }
    }
}
