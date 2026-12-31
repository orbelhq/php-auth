<?php

declare(strict_types=1);

namespace Members\Users\Application;

use Members\Users\Domain\UserId;
use Orbel\Application\View;

final readonly class UserView extends View
{
    public function __construct(public UserId $id) {}
}
