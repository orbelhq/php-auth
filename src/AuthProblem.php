<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Http\Message\Problem;

/** @internal */
final class AuthProblem
{
    /** One sentence for all the reasons: a stranger learns nothing. */
    public static function wrongCode(): Problem
    {
        $sentence = 'This code is wrong, or too old. Ask for another one.';

        return new Problem(401, 'wrong_code', $sentence, headers: ['WWW-Authenticate' => 'Bearer']);
    }

    public static function emailTaken(): Problem
    {
        return new Problem(409, 'email_taken', 'Another account has this email.');
    }

    public static function authenticatorExists(): Problem
    {
        $sentence = 'This account has an authenticator application already. Give its code, or a recovery code.';

        return new Problem(409, 'authenticator_exists', $sentence);
    }

    /** It does not say whether this device has a PIN. */
    public static function wrongPin(): Problem
    {
        $sentence = 'This PIN is wrong. After 5 errors, sign in another way.';

        return new Problem(401, 'wrong_pin', $sentence, headers: ['WWW-Authenticate' => 'Bearer']);
    }

    public static function weakPin(): Problem
    {
        $sentence = 'A PIN has 4 to 8 digits, that are neither all the same nor in order.';

        return new Problem(422, 'weak_pin', $sentence);
    }

    public static function pinNotFound(): Problem
    {
        return new Problem(404, 'pin_not_found', 'This PIN does not exist.');
    }
}
