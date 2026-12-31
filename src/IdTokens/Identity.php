<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use SensitiveParameter;

/**
 * Who a right token names.
 *
 * @internal
 */
final readonly class Identity
{
    /**
     * @param string $subject the number of this person at this company, which never changes
     * @param string $clientId the application that asked for the token
     * @param ?string $email null when the company does not hold this mailbox itself
     */
    public function __construct(
        public IdentityProvider $provider,
        public string $subject,
        public string $clientId,
        public ?string $email,
        #[SensitiveParameter]
        public string $nonce,
    ) {}
}
