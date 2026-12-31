<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\RSA\RS256;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AttestationStatement\PackedAttestationStatementSupport;

/**
 * What a device can say about itself with a new passkey.
 *
 * @internal
 */
final readonly class PasskeyAttestations
{
    /** Asked for `none`, a browser still leaves the `packed` one that the passkey signs itself. */
    public static function accepted(): AttestationStatementSupportManager
    {
        return new AttestationStatementSupportManager([
            new NoneAttestationStatementSupport(),
            new PackedAttestationStatementSupport(Manager::create()->add(new ES256(), new RS256())),
        ]);
    }
}
