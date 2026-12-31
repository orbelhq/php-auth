<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

/**
 * What the database keeps of a passkey that the library accepted.
 *
 * @internal
 */
final readonly class NewCredential
{
    public function __construct(public string $hash, public string $record) {}

    /** The identifier that the device chose has up to 1,023 bytes: this one has always the same length. */
    public static function hashOf(string $id): string
    {
        return hash('sha256', $id);
    }
}
