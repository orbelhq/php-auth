<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens;

use Orbel\Application\Caller;

/** @internal */
final readonly class RevokeAppleToken
{
    public function __construct(private AppleTokens $tokens) {}

    public function run(Caller $caller, string $linkId): void
    {
        $this->tokens->revoke($linkId);
    }
}
