<?php

declare(strict_types=1);

use Orbel\SignIn\SignInMethod;

SignInMethod::smsOtp('CI', 'CA', 'FR')->perDay(12);
SignInMethod::google()->createsAccount();
SignInMethod::passkey();
SignInMethod::pin();
