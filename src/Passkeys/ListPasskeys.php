<?php

declare(strict_types=1);

namespace Orbel\SignIn\Passkeys;

use Orbel\Application\Caller;
use Orbel\Application\Page;
use Orbel\Domain\ListOf;

/** @internal */
final readonly class ListPasskeys
{
    public function __construct(private Passkeys $passkeys) {}

    /** @return Page<PasskeyView> */
    #[ListOf(PasskeyView::class)]
    public function run(Caller $caller): Page
    {
        return new Page($this->passkeys->listOf($caller->id), null);
    }
}
