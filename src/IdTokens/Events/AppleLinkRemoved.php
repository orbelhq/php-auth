<?php

declare(strict_types=1);

namespace Orbel\SignIn\IdTokens\Events;

/**
 * The token of Apple stays in the table of the links, where a change of `AUTH_KEY` finds it (J52).
 *
 * @internal
 */
final readonly class AppleLinkRemoved
{
    public function __construct(public string $linkId) {}
}
