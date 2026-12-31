<?php

declare(strict_types=1);

use Members\Users\Application\CreateUser;
use Members\Users\Application\EraseUser;
use Members\Users\Application\ResumeUser;
use Members\Users\Application\SignIn;
use Members\Users\Application\SuspendUser;
use Orbel\Routing\Route;
use Orbel\SignIn\ChangeEmail;
use Orbel\SignIn\ChangePassword;
use Orbel\SignIn\ConfirmEmail;
use Orbel\SignIn\ForgotPassword;
use Orbel\SignIn\ResetPassword;

Route::post('/v1/users', CreateUser::class, 201)->public();
Route::post('/v1/sessions', SignIn::class, 201)->public()->limitSignInAttempts('email');
Route::post('/v1/password/forgot', ForgotPassword::class, 202)->public();
Route::post('/v1/password/reset', ResetPassword::class, 204)->public();
Route::post('/v1/password/change', ChangePassword::class, 204);
Route::post('/v1/email/change', ChangeEmail::class, 202);
Route::post('/v1/email/confirm', ConfirmEmail::class, 204);
Route::post('/v1/users/{userId}/suspend', SuspendUser::class, 204);
Route::post('/v1/users/{userId}/resume', ResumeUser::class, 204);
Route::post('/v1/users/{userId}/erase', EraseUser::class, 204);
