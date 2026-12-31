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

    case SignInBySms = 'sign_in_by_sms';

    case NewPassword = 'new_password';

    case NewEmail = 'new_email';

    case NewPhone = 'new_phone';

    /** Without a code: the old email stays here until its message leaves (J32). */
    case EmailReplaced = 'email_replaced';

    /** Without a code, as the old email. */
    case PhoneReplaced = 'phone_replaced';

    public function hasACode(): bool
    {
        return $this !== self::EmailReplaced && $this !== self::PhoneReplaced;
    }
}
