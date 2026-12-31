<?php

declare(strict_types=1);

namespace Orbel\SignIn\Pins;

use Orbel\Composition\Package\PackageTable;
use Orbel\Persistence\Transaction\Transaction;
use Orbel\Routing\Route;
use Orbel\Routing\RouteCollector;
use Orbel\SignIn\AuthServices;
use Orbel\SignIn\SignInWay;
use Override;

/** @internal */
final class Pin extends SignInWay
{
    private const string TABLE = __DIR__ . '/../../stubs/create_pins.sql';

    #[Override]
    public function routes(): array
    {
        return RouteCollector::in(static function (): void {
            Route::post('/v1/pins', AddPin::class, 201)->recentLogin();
            Route::delete('/v1/pins/{pinId}', RemovePin::class)->withoutIfMatch();
            Route::post('/v1/pin-sessions', SignInWithPin::class, 201)
                ->public()
                ->outsideTransaction()
                ->limitSignInAttempts('deviceKey');
        }, self::class)->routes;
    }

    #[Override]
    public function tables(): array
    {
        return [new PackageTable(self::TABLE, 'orbel add auth --with pin')];
    }

    #[Override]
    public function accountParts(Transaction $transaction): array
    {
        return [new PinRevocation($transaction)];
    }

    #[Override]
    public function objects(AuthServices $services): array
    {
        $core = $services->core;
        $pins = new Pins($core->transaction, isMfaAsked: $core->secondProofs !== null);

        return [
            AddPin::class => new AddPin($pins, $core->project->sessionsFor(AddPin::class)),
            RemovePin::class => new RemovePin($pins),
            SignInWithPin::class => new SignInWithPin(
                $core->transaction,
                $pins,
                $services->users,
                $core->project->sessionsFor(SignInWithPin::class),
            ),
        ];
    }
}
