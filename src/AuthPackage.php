<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Config\Settings;
use Orbel\Jobs\JobCollector;
use Orbel\Jobs\Listen;
use Orbel\Package\DeclaredFile;
use Orbel\Package\Package;
use Orbel\Package\PackageTable;
use Orbel\Package\Services;
use Orbel\Persistence\Transaction;
use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\Security\Mfa;
use Orbel\SignIn\Emails\EmailReplacedNotification;
use Orbel\SignIn\Emails\Events\EmailReplaced;
use Orbel\SignIn\Otps\Events\OtpRequested;
use Orbel\SignIn\Otps\OtpNotification;
use Orbel\SignIn\Otps\Otps;
use Orbel\SignIn\Otps\SendOtp;
use Orbel\SignIn\Otps\SignInWithEmailOtp;
use Override;

/** @internal */
final readonly class AuthPackage implements Package
{
    private const string COMMAND = 'orbel add auth';

    private function __construct(private SignInMethods $methods, private AuthSettings $settings) {}

    #[Override]
    public static function file(): string
    {
        return 'SignInMethods.php';
    }

    #[Override]
    public static function settingNames(): array
    {
        return AuthSettings::NAMES;
    }

    #[Override]
    public static function routeActions(): array
    {
        return [
            ForgotPassword::class,
            ResetPassword::class,
            ChangePassword::class,
            ChangeEmail::class,
            ConfirmEmail::class,
        ];
    }

    #[Override]
    public static function declaredIn(?DeclaredFile $file, Settings $settings): self
    {
        return new self(SignInMethods::in($file), AuthSettings::read($settings));
    }

    #[Override]
    public function routes(): array
    {
        if (!$this->methods->has('emailOtp')) {
            return [];
        }

        return RouteCollector::in(static function (): void {
            Route::post('/v1/otps', SendOtp::class, 202)->public()->outsideTransaction();
            Route::post('/v1/otp-sessions', SignInWithEmailOtp::class, 201)
                ->public()
                ->outsideTransaction()
                ->limitSignInAttempts('id');
        }, self::class)->routes;
    }

    #[Override]
    public function completeRoutes(array $routes): void
    {
        foreach ($routes as $route) {
            $this->complete($route);
        }
    }

    private function complete(Route $route): void
    {
        if (in_array($route->action, self::routeActions(), true)) {
            $route->outsideTransaction();
        }

        if (in_array($route->action, [ChangePassword::class, ChangeEmail::class, ConfirmEmail::class], true)) {
            $route->recentLogin();
        }

        if ($route->action === ChangePassword::class) {
            $route->header('Authorization', 'authorization');
        }
    }

    #[Override]
    public function usesSessions(): bool
    {
        return true;
    }

    #[Override]
    public function tables(): array
    {
        return [new PackageTable(dirname(__DIR__) . '/stubs/create_otps.sql', self::COMMAND, Otps::oldRows())];
    }

    #[Override]
    public function events(): array
    {
        return [OtpRequested::class, EmailReplaced::class];
    }

    #[Override]
    public function listeners(): array
    {
        $listeners = JobCollector::in(static function (): void {
            Listen::to('OtpRequested', OtpNotification::class)->within('10 minutes');
            Listen::to('EmailReplaced', EmailReplacedNotification::class);
        }, self::class, 'Auth');

        return JobCollector::only(Listen::class, $listeners, self::class);
    }

    #[Override]
    public function teamActions(): array
    {
        return [];
    }

    #[Override]
    public function mfa(Transaction $transaction): ?Mfa
    {
        return null;
    }

    #[Override]
    public function accountParts(Transaction $transaction): array
    {
        return [new Otps($transaction)];
    }

    #[Override]
    public function renewals(Transaction $transaction): array
    {
        return [];
    }

    #[Override]
    public function objects(Services $core): array
    {
        return new AuthObjects($core, $this->settings)->all();
    }
}
