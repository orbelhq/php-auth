<?php

declare(strict_types=1);

namespace Members\Users\Domain\Errors;

use Orbel\Domain\Error\Conflict;
use Override;

final class ErasureRefused extends Conflict
{
    #[Override]
    protected $message = 'This account must stay for now.';
}
