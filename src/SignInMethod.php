<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\SignIn\Authenticators\SecondProof;
use Orbel\SignIn\IdTokens\IdentityProvider;
use Orbel\SignIn\IdTokens\IdToken;
use Orbel\SignIn\Otps\EmailOtp;
use Orbel\SignIn\Passkeys\Passkey;
use Orbel\SignIn\Phones\SmsOtp;
use Orbel\SignIn\Pins\Pin;

/** The other ways to sign in, one on each line of `EntryPoints/SignInMethods.php`. */
final class SignInMethod
{
    /** A code that arrives by email. */
    public static function emailOtp(): EmailOtp
    {
        $line = new EmailOtp();
        SignInMethods::add('emailOtp', $line);

        return $line;
    }

    /**
     * A code that arrives by SMS, on a phone of these countries.
     *
     * @param string ...$countries of ISO 3166, such as `CI`
     */
    public static function smsOtp(string ...$countries): SmsOtp
    {
        $line = new SmsOtp(array_values($countries));
        SignInMethods::add('smsOtp', $line);

        return $line;
    }

    /** A few digits that open a session again, on a device that already signed in. */
    public static function pin(): void
    {
        SignInMethods::add('pin', new Pin());
    }

    /** The finger, the face or the code of a device. A user adds it once signed in another way. */
    public static function passkey(): void
    {
        SignInMethods::add('passkey', new Passkey());
    }

    /** The button « Sign in with Google ». */
    public static function google(): IdToken
    {
        return self::idToken(IdentityProvider::Google);
    }

    /** The button « Sign in with Apple ». */
    public static function apple(): IdToken
    {
        return self::idToken(IdentityProvider::Apple);
    }

    private static function idToken(IdentityProvider $provider): IdToken
    {
        $line = new IdToken($provider);
        SignInMethods::add($provider->value, $line);

        return $line;
    }

    /** Every sign in then waits for a second proof, except after the ones that this line exempts. */
    public static function mfa(): SecondProof
    {
        return SignInMethods::askMfa();
    }
}
