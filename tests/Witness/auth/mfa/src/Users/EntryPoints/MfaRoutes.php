<?php

declare(strict_types=1);

use Members\Users\Application\SignInWithBadge;
use Members\Users\Application\SignInWithPinPad;
use Orbel\Routing\Route;
use Orbel\SignIn\ResetMfa;

Route::post('/v1/users/{userId}/reset-mfa', ResetMfa::class)->public();
Route::post('/v1/badge-sessions', SignInWithBadge::class, 201)
    ->public()
    ->withoutMfa()
    ->limitSignInAttempts('userId');
Route::post('/v1/pin-pad-sessions', SignInWithPinPad::class, 201)->public()->limitSignInAttempts('userId');
