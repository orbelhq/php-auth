<?php

declare(strict_types=1);

use Orbel\SignIn\SignInMethod;

SignInMethod::emailOtp()->createsAccount();
SignInMethod::smsOtp('CI', 'CA', 'FR')->perDay(12)->createsAccount();
