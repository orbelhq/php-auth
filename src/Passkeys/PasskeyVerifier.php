<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Closure;
use Exception;
use SensitiveParameter;
use TypeError;
use ValueError;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredential;

/**
 * The library that checks the passkeys is called here, and nowhere else (J46).
 *
 * @internal
 */
final readonly class PasskeyVerifier
{
    private PasskeyOptions $options;

    private CeremonyStepManagerFactory $steps;

    public function __construct(private PasskeySite $site, private PasskeyFormat $format)
    {
        $this->options = new PasskeyOptions($site->domain);
        $this->steps = new CeremonyStepManagerFactory();
        $this->steps->setAllowedOrigins($site->origins);
        $this->steps->setAttestationStatementSupportManager(PasskeyAttestations::accepted());
    }

    /** The library accepts a page in the frame of another website when the browser does not name this website. */
    public function read(#[SensitiveParameter] string $credential): PublicKeyCredential
    {
        return self::refusing(function () use ($credential): PublicKeyCredential {
            $answer = $this->format->readCredential($credential);

            return !$answer->response->clientDataJSON->crossOrigin
                ? $answer
                : throw new PasskeyRefused('A page in a frame asked for this passkey.');
        });
    }

    public function checkNew(PublicKeyCredential $credential, string $challenge, string $userId): CredentialRecord
    {
        $asked = $this->options->toAdd($challenge, PasskeyOptions::user($userId, ''));

        return self::refusing(fn(): CredentialRecord => new AuthenticatorAttestationResponseValidator(
            $this->steps->creationCeremony(),
        )->check(self::creation($credential), $asked, $this->site->domain));
    }

    public function check(PublicKeyCredential $credential, string $challenge, CredentialRecord $known): CredentialRecord
    {
        $asked = $this->options->toSignIn($challenge);

        return self::refusing(fn(): CredentialRecord => new AuthenticatorAssertionResponseValidator(
            $this->steps->requestCeremony(),
        )->check($known, self::signature($credential), $asked, $this->site->domain, null));
    }

    private static function creation(PublicKeyCredential $credential): AuthenticatorAttestationResponse
    {
        return $credential->response instanceof AuthenticatorAttestationResponse
            ? $credential->response
            : throw new PasskeyRefused('This is not a new passkey.');
    }

    private static function signature(PublicKeyCredential $credential): AuthenticatorAssertionResponse
    {
        return $credential->response instanceof AuthenticatorAssertionResponse
            ? $credential->response
            : throw new PasskeyRefused('This is not a signature.');
    }

    /**
     * The library has a kind of error for each wrong byte that a stranger can send.
     *
     * @template T
     * @param Closure(): T $check
     * @return T
     */
    private static function refusing(Closure $check): mixed
    {
        try {
            return $check();
        } catch (Exception|TypeError|ValueError $error) {
            throw new PasskeyRefused('The library refused this passkey.', previous: $error);
        }
    }
}
