<?php

declare(strict_types=1);

namespace Members\Users\Domain\Errors;

use Orbel\Domain\Error\Invalid;
use Override;

final class InvalidEmail extends Invalid
{
    #[Override]
    protected $message = 'An email is written as ada@example.com.';
}
