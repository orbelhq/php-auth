<?php

declare(strict_types=1);

namespace App\Users\Application;

use App\Users\Domain\UserId;
use Orbel\Application\View;
use SensitiveParameter;

/** The password is only shown here. */
final readonly class TemporaryPasswordView extends View
{
    public function __construct(public UserId $id, #[SensitiveParameter] public string $temporaryPassword) {}
}
