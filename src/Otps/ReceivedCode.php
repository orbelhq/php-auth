<?php

declare(strict_types=1);

namespace Orbel\SignIn\Otps;

use SensitiveParameter;

/** @internal */
final readonly class ReceivedCode
{
    /** @param string $requestId the number that came back with the request */
    public function __construct(
        public OtpPurpose $purpose,
        public string $requestId,
        #[SensitiveParameter]
        public string $digits,
    ) {}
}
