<?php

declare(strict_types=1);

namespace Orbel\SignIn\Authenticators;

use Orbel\Application\View;
use SensitiveParameter;

/** All of it is only shown here. */
final readonly class NewAuthenticator extends View
{
    /**
     * @internal
     * @param string $uri the application of the user reads it as a QR code
     * @param list<string> $recoveryCodes
     */
    public function __construct(
        public AuthenticatorId $id,
        #[SensitiveParameter]
        public string $secret,
        #[SensitiveParameter]
        public string $uri,
        #[SensitiveParameter]
        public array $recoveryCodes,
    ) {}
}
