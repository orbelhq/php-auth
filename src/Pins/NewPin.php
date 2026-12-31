<?php

declare(strict_types=1);

namespace Orbel\SignIn\Pins;

use Orbel\Application\View;

/** The key is only shown here: the application keeps it in the safe of the phone. */
final readonly class NewPin extends View
{
    /** @internal */
    public function __construct(public PinId $id, public string $deviceKey) {}
}
