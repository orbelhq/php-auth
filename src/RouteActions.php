<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use LogicException;
use Orbel\Routing\Route;

/**
 * The actions of the package that a project names on its own routes, and what their routes need (T8, J30).
 *
 * @internal
 */
final readonly class RouteActions
{
    public const array ALL = [
        ForgotPassword::class,
        ResetPassword::class,
        ChangePassword::class,
        ChangeEmail::class,
        ConfirmEmail::class,
        ResetMfa::class,
    ];

    private const array FOR_A_RECENT_LOGIN = [ChangePassword::class, ChangeEmail::class, ConfirmEmail::class];

    public static function complete(Route $route, SignInMethods $methods): void
    {
        if ($route->action === ResetMfa::class) {
            self::requireMfa($route, $methods);

            return;
        }

        if (in_array($route->action, self::ALL, true)) {
            $route->outsideTransaction();
        }

        if (in_array($route->action, self::FOR_A_RECENT_LOGIN, true)) {
            $route->recentLogin();
        }

        if ($route->action === ChangePassword::class) {
            $route->header('Authorization', 'authorization');
        }
    }

    private static function requireMfa(Route $route, SignInMethods $methods): void
    {
        if ($methods->secondProof === null) {
            throw new LogicException(
                "{$route->method} {$route->path} names ResetMfa, and this project asks no second proof. "
                . 'Write SignInMethod::mfa(); in SignInMethods.php, or delete this route (J22).',
            );
        }
    }
}
