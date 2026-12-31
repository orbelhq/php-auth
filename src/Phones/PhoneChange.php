<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

use Orbel\Application\Caller;
use Orbel\SignIn\Otps\OtpPurpose;
use Orbel\SignIn\Otps\OtpRequest;

/** @internal */
final readonly class PhoneChange
{
    public function __construct(private Phones $phones, private Countries $countries) {}

    /** @return ?OtpRequest the message for the old phone, when an SMS can still reach it */
    public function replace(Caller $caller, string $phone): ?OtpRequest
    {
        $old = $this->phones->findOf($caller->id);
        $this->phones->replace($caller->id, $phone);
        $isTold = $old !== null && $old !== $phone && $this->countries->isServed($old);

        return $isTold ? OtpRequest::toOldContact(OtpPurpose::PhoneReplaced, $old) : null;
    }
}
