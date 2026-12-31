<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use LogicException;
use Orbel\Config\Settings;
use Orbel\Jobs\JobCollector;
use Orbel\Jobs\Listen;
use Orbel\Package\DeclaredFile;
use Orbel\Package\Package;
use Orbel\Package\PackageTable;
use Orbel\Package\Services;
use Orbel\Persistence\Outbox;
use Orbel\Persistence\Transaction;
use Orbel\Routing\Route;
use Orbel\Security\Mfa;
use Orbel\Security\MfaEnrollments;
use Orbel\SignIn\Emails\EmailReplacedNotification;
use Orbel\SignIn\IdTokens\LinkedAccounts;
use Orbel\SignIn\Otps\Events\EmailReplaced;
use Orbel\SignIn\Otps\Events\OtpRequested;
use Orbel\SignIn\Otps\OtpNotification;
use Orbel\SignIn\Otps\Otps;
use Override;

/** @internal */
final readonly class AuthPackage implements Package
{
    private const string COMMAND = 'orbel add auth';

    /** @var list<SignInWay> */
    private array $ways;

    private function __construct(private SignInMethods $methods, private AuthSettings $settings)
    {
        $this->ways = [...$methods->all(), ...LinkedAccounts::in($methods, $settings)];
    }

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
            ResetMfa::class,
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
        return array_merge(...array_map(static fn(SignInWay $way): array => $way->routes(), $this->ways));
    }

    #[Override]
    public function completeRoutes(array $routes): void
    {
        foreach ($routes as $route) {
            $this->complete($route);
        }

        foreach ($this->ways as $way) {
            $way->checkRoutes($routes);
        }
    }

    private function complete(Route $route): void
    {
        if ($route->action === ResetMfa::class) {
            $this->requireMfa($route);

            return;
        }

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

    private function requireMfa(Route $route): void
    {
        if ($this->methods->secondProof === null) {
            throw new LogicException(
                "{$route->method} {$route->path} names ResetMfa, and this project asks no second proof. "
                . 'Write SignInMethod::mfa(); in SignInMethods.php, or delete this route (J22).',
            );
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
        $codes = new PackageTable(dirname(__DIR__) . '/stubs/create_otps.sql', self::COMMAND, Otps::oldRows());

        return [
            $codes,
            ...array_merge(...array_map(static fn(SignInWay $way): array => $way->tables(), $this->ways)),
        ];
    }

    #[Override]
    public function events(): array
    {
        return [
            OtpRequested::class,
            EmailReplaced::class,
            ...array_merge(...array_map(static fn(SignInWay $way): array => $way->events(), $this->ways)),
        ];
    }

    #[Override]
    public function listeners(): array
    {
        $listeners = JobCollector::in(function (): void {
            Listen::to('OtpRequested', OtpNotification::class)->within('10 minutes');
            Listen::to('EmailReplaced', EmailReplacedNotification::class);
            array_map(static fn(SignInWay $way) => $way->listen(), $this->ways);
        }, self::class, 'Auth');

        return JobCollector::only(Listen::class, $listeners, self::class);
    }

    #[Override]
    public function teamActions(): array
    {
        return $this->methods->secondProof === null ? [] : [ResetMfa::class];
    }

    #[Override]
    public function mfa(Transaction $transaction): ?Mfa
    {
        return $this->methods->secondProof?->mfa($transaction, $this->settings->secrets);
    }

    #[Override]
    public function accountParts(Transaction $transaction): array
    {
        return [new Otps($transaction), ...array_merge(...array_map(
            static fn(SignInWay $way): array => $way->accountParts($transaction),
            $this->ways,
        ))];
    }

    #[Override]
    public function partsEndedByNewPassword(Transaction $transaction, Outbox $outbox): array
    {
        return array_merge(...array_map(
            static fn(SignInWay $way): array => $way->endedByNewPassword($transaction, $outbox),
            $this->ways,
        ));
    }

    #[Override]
    public function renewals(Transaction $transaction): array
    {
        return array_merge(...array_map(
            fn(SignInWay $way): array => $way->renewals($transaction, $this->settings->secrets),
            $this->ways,
        ));
    }

    #[Override]
    public function received(): array
    {
        return [Credentials::class];
    }

    #[Override]
    public function objects(Services $core): array
    {
        $services = new AuthServices($core, $this->settings, $this->methods);
        $common = [
            ...new AuthObjects($services)->all(),
            Credentials::class => $this->credentials($core->transaction, $core->outbox),
        ];

        return array_merge($common, ...array_map(
            static fn(SignInWay $way): array => $way->objects($services),
            $this->ways,
        ));
    }

    private function credentials(Transaction $transaction, Outbox $outbox): Credentials
    {
        $endedByNewPassword = $this->partsEndedByNewPassword($transaction, $outbox);
        $endedByErasure = array_map(
            static fn(SignInWay $way): array => $way->endedByErasure($transaction),
            $this->ways,
        );

        return new Credentials(
            array_merge($this->accountParts($transaction), $endedByNewPassword, ...$endedByErasure),
            new MfaEnrollments($transaction),
        );
    }
}
