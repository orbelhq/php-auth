<?php

declare(strict_types=1);

use Orbel\SignIn\IdTokens\SignInWithIdToken;
use Orbel\SignIn\SignInMethod;

SignInMethod::emailOtp();
SignInMethod::google()->createsAccount();
SignInMethod::apple()->createsAccount();
SignInMethod::mfa()->exceptAfter(SignInWithIdToken::class);
