<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Application\Caller;

/** @internal */
final readonly class RemovePasskey
{
    public function __construct(private Passkeys $passkeys) {}

    public function run(Caller $caller, PasskeyId $passkeyId): void
    {
        $this->passkeys->remove($passkeyId, $caller->id);
    }
}
