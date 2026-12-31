<?php

declare(strict_types=1);

namespace App\Users\Domain\Errors;

use Orbel\Domain\Error\Conflict;
use Override;

final class PasswordChangeRequired extends Conflict
{
    #[Override]
    protected $message = 'This password is temporary. Send it again with yours in newPassword.';
}
