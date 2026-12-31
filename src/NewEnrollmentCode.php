<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Application\View;
use SensitiveParameter;

/** The team tells it to the user by voice, never by email. */
final readonly class NewEnrollmentCode extends View
{
    /** @internal */
    public function __construct(#[SensitiveParameter] public string $enrollmentCode) {}
}
