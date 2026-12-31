<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Orbel\Persistence\Aggregate\Outbox;
use Override;

/** For a test that looks at something else. */
final readonly class ForgottenEvents implements Outbox
{
    #[Override]
    public function add(string $aggregate, array $events): void {}
}
