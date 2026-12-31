<?php

declare(strict_types=1);

namespace Members\Users\Application;

use Members\Users\Domain\EmailAddress;

final class CreateUserInput
{
    public EmailAddress $email;

    public ?string $password = null;
}
