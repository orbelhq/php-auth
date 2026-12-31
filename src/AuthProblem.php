<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Http\Message\Problem;
use Orbel\Validation\Fault;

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

    public static function phoneTaken(): Problem
    {
        return new Problem(409, 'phone_taken', 'Another account has this phone.');
    }

    public static function invalidPhone(): Problem
    {
        $sentence = 'is a mobile, written whole with the code of its country, such as +2250707070707';

        return Problem::invalid([new Fault('phone', 'invalid_phone', $sentence)]);
    }

    public static function countryNotSupported(): Problem
    {
        $sentence = 'No SMS leaves to the phones of this country.';

        return new Problem(422, 'country_not_supported', $sentence);
    }

    public static function oneContactRequired(): Problem
    {
        return Problem::invalid([
            new Fault('email', 'exactly_one_required', 'or phone is required, and not both'),
            new Fault('phone', 'exactly_one_required', 'or email is required, and not both'),
        ]);
    }

    /** The same for all the reasons: a stranger learns nothing. */
    public static function wrongPasskey(): Problem
    {
        $sentence = 'This passkey is not accepted. Begin again, or sign in another way.';

        return new Problem(401, 'wrong_passkey', $sentence, headers: ['WWW-Authenticate' => 'Bearer']);
    }

    public static function passkeyExists(): Problem
    {
        return new Problem(409, 'passkey_exists', 'This passkey was added already.');
    }

    public static function tooManyPasskeys(): Problem
    {
        return new Problem(409, 'too_many_passkeys', 'This account has 20 passkeys. Remove one first.');
    }

    public static function passkeyNotFound(): Problem
    {
        return new Problem(404, 'passkey_not_found', 'This passkey does not exist.');
    }

    /** One sentence for all the reasons: a stranger learns nothing. */
    public static function wrongIdToken(): Problem
    {
        $sentence = 'This token is not accepted. Ask for a new nonce, then begin again.';

        return new Problem(401, 'wrong_id_token', $sentence, headers: ['WWW-Authenticate' => 'Bearer']);
    }

    public static function accountNotLinked(): Problem
    {
        $sentence = 'This account of Google or Apple opens no account here. Sign in another way, then link it.';

        return new Problem(401, 'account_not_linked', $sentence, headers: ['WWW-Authenticate' => 'Bearer']);
    }

    public static function accountExists(): Problem
    {
        $sentence = 'An account has this email already. Sign in as usual, then link this account to it.';

        return new Problem(409, 'account_exists', $sentence);
    }

    public static function tooManyAccountLinks(): Problem
    {
        $sentence = 'This account has 20 linked accounts. Remove one first.';

        return new Problem(409, 'too_many_account_links', $sentence);
    }

    public static function accountAlreadyLinked(): Problem
    {
        return new Problem(409, 'account_already_linked', 'This account of Google or Apple is linked already.');
    }

    public static function accountLinkNotFound(): Problem
    {
        return new Problem(404, 'account_link_not_found', 'This linked account does not exist.');
    }

    public static function lastSignInMethod(): Problem
    {
        $sentence = 'Nothing else opens this account. Add a password, an email or a phone first.';

        return new Problem(409, 'last_sign_in_method', $sentence);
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
