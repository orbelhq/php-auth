<?php

declare(strict_types=1);

use Orbel\SignIn\Passkeys\SignInWithPasskey;
use Orbel\SignIn\SignInMethod;

SignInMethod::emailOtp();
SignInMethod::passkey();
SignInMethod::mfa()->exceptAfter(SignInWithPasskey::class);
