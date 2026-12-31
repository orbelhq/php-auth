<?php

declare(strict_types=1);

use Orbel\SignIn\SignInMethod;

SignInMethod::emailOtp();
SignInMethod::smsOtp('CI', 'CA', 'FR')->perDay(12);
