<?php

declare(strict_types=1);

namespace App\Users\Domain\Errors;

use Orbel\Domain\Error\Conflict;
use Override;

final class TemporaryPasswordExpired extends Conflict
{
    #[Override]
    protected $message = 'This temporary password is too old. Ask the team for another one.';
}
