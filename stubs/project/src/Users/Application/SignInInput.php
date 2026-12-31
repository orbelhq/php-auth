<?php

declare(strict_types=1);

namespace App\Users\Application;

use App\Users\Domain\UserEmail;
use Orbel\Validation\Length;

final class SignInInput
{
    public UserEmail $email;

    public string $password;

    public ?string $newPassword = null;

    #[Length(0, 100)]
    public string $deviceName = '';
}
