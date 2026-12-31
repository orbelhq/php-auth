<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

/**
 * The passkey that signs in, as the database holds it.
 *
 * @internal
 */
final readonly class KeptPasskey
{
    /** @param string $record what the library needs to check a signature */
    public function __construct(public string $id, public string $userId, public string $record) {}

    public function with(string $record): self
    {
        return new self($this->id, $this->userId, $record);
    }
}
