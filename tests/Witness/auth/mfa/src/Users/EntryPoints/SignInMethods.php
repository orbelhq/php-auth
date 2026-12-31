<?php

declare(strict_types=1);

use Orbel\SignIn\Pins\SignInWithPin;
use Orbel\SignIn\SignInMethod;

SignInMethod::emailOtp();
SignInMethod::pin();
SignInMethod::mfa()->exceptAfter(SignInWithPin::class);
