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
}
