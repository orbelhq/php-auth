<?php

declare(strict_types=1);

namespace Members\Users\Domain\Errors;

use Orbel\Domain\Error\Conflict;
use Override;

final class EmailAlreadyUsed extends Conflict
{
    #[Override]
    protected $message = 'This email is already used.';
}
