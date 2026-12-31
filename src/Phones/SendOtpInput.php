<?php

declare(strict_types=1);

namespace Orbel\SignIn\Phones;

/** @internal */
final class SendOtpInput
{
    public string $email = '';

    public string $phone = '';
}
