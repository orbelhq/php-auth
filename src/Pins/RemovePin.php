<?php

declare(strict_types=1);

namespace Orbel\SignIn\Pins;

use Orbel\Application\Caller;

/** @internal */
final readonly class RemovePin
{
    public function __construct(private Pins $pins) {}

    public function run(Caller $caller, PinId $pinId): void
    {
        $this->pins->remove($pinId, $caller->id);
    }
}
