<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

/**
 * Whose account a contact opens.
 *
 * @internal
 */
interface OtpAccounts
{
    /** @return OtpRequest one that sends nothing, when nobody has this contact and the project creates no account */
    public function requestFor(string $contact): OtpRequest;

    /** @return string the user, whom the first right code creates */
    public function findOrCreate(string $contact): string;
}
