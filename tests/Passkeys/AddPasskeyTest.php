<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use Orbel\Application\Caller;
use Orbel\Application\Json;
use Orbel\Clock\SystemClock;
use Orbel\Config\Settings;
use Orbel\Security\Sessions;
use Orbel\Security\WrongCredentials;
use Orbel\SignIn\Passkeys\AddPasskey;
use Orbel\SignIn\Passkeys\PasskeyChallenges;
use Orbel\SignIn\Passkeys\PasskeyCheck;
use Orbel\SignIn\Passkeys\PasskeyFormat;
use Orbel\SignIn\Passkeys\Passkeys;
use Orbel\SignIn\Passkeys\PasskeySite;
use Orbel\SignIn\Passkeys\PasskeyVerifier;
use Orbel\SignIn\Tests\AuthDatabase;
use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class AddPasskeyTest extends TestCase
{
    public function testShowsThePasskeyWithoutItsKey(): void
    {
        $project = UserPasskey::project();

        $added = UserPasskey::of($project, $project->signIn())->add();

        self::assertSame(201, $added->status);
        self::assertSame(['id', 'name', 'createdAt', 'lastUsedAt'], array_keys($added->body));
        self::assertSame([UserPasskey::NAME, null], array_values(array_diff_key($added->body, [
            'id' => true,
            'createdAt' => true,
        ])));
    }

    #[DataProviderExternal(WrongCeremony::class, 'all')]
    public function testRefusesWhatNoHonestDeviceCreates(WrongCeremony $wrong): void
    {
        $project = UserPasskey::project();

        $refused = UserPasskey::of($project, $project->signIn())->add($wrong->change(...));

        self::assertSame([401, 'wrong_passkey'], [$refused->status, $refused->code]);
    }

    /** A browser removes what a device says about itself, except this signature. */
    public function testAcceptsAPasskeyThatSignsItself(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::of($project, $project->signIn());

        $added = $passkey->add(static fn(Ceremony $ceremony): bool => $ceremony->isSelfAttested = true);

        self::assertSame([201, 201], [$added->status, $passkey->signIn()->status]);
    }

    public function testKnowsAPasskeyUnderTheIdentifierThatTheDeviceSigned(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());
        $tom = $passkey->to($project, self::tokenOfTom($project));
        $asked = $tom->input();
        $signed = rtrim(strtr(base64_encode($passkey->device->id), '+/', '-_'), '=');

        $refused = $project->post('/v1/passkeys', [
            'id' => $asked->id->value,
            'credential' => str_replace($signed, 'AAAA', $asked->credential),
            'name' => UserPasskey::NAME,
        ], self::tokenOfTom($project));

        self::assertSame('passkey_exists', $refused->code);
    }

    public function testRefusesASignatureInPlaceOfANewPasskey(): void
    {
        $project = UserPasskey::project();
        $token = $project->signIn();

        $refused = $project->post('/v1/passkeys', [
            'id' => UserPasskey::of($project, $token)->askToAdd()->body['id'] ?? '',
            'credential' => new Device()->sign(new Ceremony('webauthn.create', 'AAAA', UserPasskey::DOMAIN)),
            'name' => UserPasskey::NAME,
        ], $token);

        self::assertSame('wrong_passkey', $refused->code);
    }

    public function testKeepsARequestForTheUserWhoAsked(): void
    {
        $project = UserPasskey::project();
        $asked = UserPasskey::of($project, $project->signIn())->askToAdd();

        self::assertSame('wrong_passkey', UserPasskey::of($project, self::tokenOfTom($project))->send($asked)->code);
    }

    public function testNeverAddsAPasskeyWithTheRequestOfASignIn(): void
    {
        $project = UserPasskey::project();
        $asked = $project->post('/v1/passkey-challenges');

        $refused = UserPasskey::of($project, $project->signIn())->send($asked, UserPasskey::signRightly(...));

        self::assertSame('wrong_passkey', $refused->code);
    }

    public function testGivesAPasskeyToOneAccount(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());

        $again = [$passkey->add(), $passkey->to($project, self::tokenOfTom($project))->add()];

        self::assertSame(['passkey_exists', 'passkey_exists'], array_column($again, 'code'));
        self::assertCount(1, $project->column('SELECT id FROM passkeys'));
    }

    public function testKeepsTwentyPasskeysPerUser(): void
    {
        $project = UserPasskey::project();
        $ada = UserPasskey::of($project, $project->signIn());
        $asked = [$ada->askToAdd(), $ada->askToAdd()];

        for ($number = 1; $number <= 19; $number++) {
            $ada->on(new Device())->add();
        }

        $last = [$ada->send($asked[0])->code, $ada->on(new Device())->send($asked[1])->code];
        self::assertSame(['', 'too_many_passkeys'], $last);
        self::assertSame('too_many_passkeys', $ada->askToAdd()->code);
        self::assertSame(201, UserPasskey::of($project, self::tokenOfTom($project))->askToAdd()->status);
    }

    public function testAsksARecentSignIn(): void
    {
        $project = UserPasskey::project();
        $ada = UserPasskey::of($project, $project->signIn());
        $project->clock->advance('599 seconds');
        $asked = $ada->askToAdd();
        $project->clock->advance('1 second');

        $refused = [$ada->askToAdd()->code, $ada->send($asked)->code];

        self::assertSame(201, $asked->status);
        self::assertSame(['recent_login_required', 'recent_login_required'], $refused);
    }

    /** Somebody else holds the old session, and would keep a way in. */
    public function testRefusesARequestThatBeganBeforeTheEndOfTheSessions(): void
    {
        $project = UserPasskey::project();
        $database = new AuthDatabase($project);
        $input = UserPasskey::of($project, $project->signIn())->input();
        $caller = new Caller(new SystemClock()->now(), Json::text($project->column('SELECT id FROM users')[0] ?? ''));
        $sessions = $database->sessionsFor(AddPasskey::class);
        $database->transaction->run(static fn() => $sessions->endAll($caller->id));

        $this->expectException(WrongCredentials::class);

        self::adding($database, $sessions)->run($caller, $input);
    }

    private static function adding(AuthDatabase $database, Sessions $sessions): AddPasskey
    {
        $transaction = $database->transaction;
        $format = new PasskeyFormat();
        $passkeys = new Passkeys($transaction, $transaction, isMfaAsked: false, isExempted: false);
        $verifier = new PasskeyVerifier(PasskeySite::read(new Settings(UserPasskey::SETTINGS)), $format);
        $check = new PasskeyCheck(new PasskeyChallenges($transaction), $passkeys, $verifier, $format);

        return new AddPasskey($transaction, $check, $passkeys, $sessions);
    }

    private static function tokenOfTom(AuthProject $project): string
    {
        $project->post('/v1/users', ['email' => 'tom@example.com', 'password' => AuthProject::PASSWORD]);

        return $project->signIn(email: 'tom@example.com');
    }
}
