<?php

declare(strict_types=1);

use Members\Users\Application\CreateUser;
use Members\Users\Application\SignIn;
use Members\Users\Application\SuspendUser;
use Orbel\Routing\Route;

Route::post('/v1/users', CreateUser::class, 201)->public();
Route::post('/v1/sessions', SignIn::class, 201)->public()->limitSignInAttempts('email');
Route::post('/v1/users/{userId}/suspend', SuspendUser::class, 204);
