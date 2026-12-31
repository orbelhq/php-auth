<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

/**
 * What a code is for: it serves for nothing else (J24).
 *
 * @internal
 */
enum OtpPurpose: string
{
    case SignIn = 'sign_in';

    case NewPassword = 'new_password';

    case NewEmail = 'new_email';

    /** Without a code: the old email stays here until its message leaves (J32). */
    case EmailReplaced = 'email_replaced';
}
