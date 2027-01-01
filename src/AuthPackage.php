<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use Orbel\Composition\Package\DeclaredFile;
use Orbel\Composition\Package\Package;
use Orbel\Composition\Package\PackageTable;
use Orbel\Composition\Package\Services;
use Orbel\Config\Settings;
use Orbel\Jobs\JobCollector;
use Orbel\Jobs\Listen;
use Orbel\Persistence\Aggregate\Outbox;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Security\SignIn\Mfa;
use Orbel\Security\SignIn\MfaEnrollments;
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
    public static function testSettings(): array
    {
        return AuthSettings::forTests();
    }

    #[Override]
    public static function routeActions(): array
    {
        return RouteActions::ALL;
    }

    #[Override]
    public static function declaredIn(?DeclaredFile $file, Settings $settings): self
    {
        return new self(SignInMethods::in($file), new AuthSettings($settings));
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
            RouteActions::complete($route, $this->methods);
        }

        foreach ($this->ways as $way) {
            $way->checkRoutes($routes);
        }
    }

    #[Override]
    public function usesSessions(): bool
    {
        return true;
    }

    #[Override]
    public function usesOutsideAccounts(): bool
    {
        return false;
    }

    #[Override]
    public function tokenVerifier(): null
    {
        return null;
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
        return $this->methods->secondProof?->mfa($transaction, $this->settings->secrets());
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
            fn(SignInWay $way): array => $way->renewals($transaction, $this->settings->secrets()),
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
            array_merge(
                $this->accountParts($transaction),
                $endedByNewPassword,
                ...[...$endedByErasure, [new FormerWays($transaction)]],
            ),
            new MfaEnrollments($transaction),
        );
    }
}
