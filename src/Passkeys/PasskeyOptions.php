<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * What the server asks a device to sign. The device always checks the person (J46).
 *
 * @internal
 */
final readonly class PasskeyOptions
{
    private const int MILLISECONDS = 300_000;

    /** ES256 and RS256, which every device and every Windows computer know between them. */
    private const array ALGORITHMS = [-7, -257];

    public function __construct(private string $domain) {}

    public function toSignIn(string $challenge): PublicKeyCredentialRequestOptions
    {
        return new PublicKeyCredentialRequestOptions(
            $challenge,
            $this->domain,
            userVerification: PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            timeout: self::MILLISECONDS,
        );
    }

    /** @param list<PublicKeyCredentialDescriptor> $known the device adds no second passkey next to one of these */
    public function toAdd(
        string $challenge,
        PublicKeyCredentialUserEntity $user,
        array $known = [],
    ): PublicKeyCredentialCreationOptions {
        return new PublicKeyCredentialCreationOptions(
            new PublicKeyCredentialRpEntity($this->domain),
            $user,
            $challenge,
            array_map(PublicKeyCredentialParameters::createPk(...), self::ALGORITHMS),
            new AuthenticatorSelectionCriteria(
                userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                residentKey: AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
            ),
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            $known,
            self::MILLISECONDS,
        );
    }

    /** The device shows the name. It keeps the identifier, which says nothing about the user. */
    public static function user(string $userId, string $name): PublicKeyCredentialUserEntity
    {
        return new PublicKeyCredentialUserEntity($name, hash('sha256', "passkey {$userId}", binary: true), $name);
    }
}
