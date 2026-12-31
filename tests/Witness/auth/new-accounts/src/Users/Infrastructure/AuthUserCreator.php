<?php

declare(strict_types=1);

namespace Members\Users\Infrastructure;

use Members\Users\Domain\EmailAddress;
use Members\Users\Domain\User;
use Members\Users\Domain\UserId;
use Members\Users\Domain\UserRepository;
use Orbel\SignIn\UserCreator;
use Override;

final readonly class AuthUserCreator implements UserCreator
{
    public function __construct(private UserRepository $users) {}

    #[Override]
    public function create(?string $email): string
    {
        $user = new User(UserId::new(), $email === null ? null : new EmailAddress($email), null);
        $this->users->save($user);

        return $user->id->value;
    }
}
