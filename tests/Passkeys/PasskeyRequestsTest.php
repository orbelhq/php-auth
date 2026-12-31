<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\IdTokens\UserIdToken;
use Orbel\SignIn\Tests\Phones\UserPhone;
use Orbel\Testing\TestAnswer;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class PasskeyRequestsTest extends TestCase
{
    public function testAsksThirtyTwoOtherBytesEachTime(): void
    {
        $project = UserPasskey::project();
        $asked = [$project->post('/v1/passkey-challenges'), $project->post('/v1/passkey-challenges')];

        $challenges = array_map(
            static fn(TestAnswer $one): string => Json::text(UserPasskey::options($one)['challenge'] ?? ''),
            $asked,
        );

        self::assertMatchesRegularExpression('/\A[\w-]{43} [\w-]{43}\z/', implode(' ', $challenges));
        self::assertCount(2, array_unique($challenges));
        self::assertSame('2030-01-07T12:05:00.000Z', $asked[0]->body['expiresAt'] ?? '');
    }

    /** With a list, anybody could learn who has an account. */
    public function testNamesNoPasskeyToAStranger(): void
    {
        $project = UserPasskey::project();
        UserPasskey::addedTo($project, $project->signIn());

        $options = UserPasskey::options($project->post('/v1/passkey-challenges'));
        unset($options['challenge']);

        self::assertSame([
            'timeout' => 300_000,
            'rpId' => UserPasskey::DOMAIN,
            'allowCredentials' => [],
            'userVerification' => 'required',
        ], $options);
    }

    public function testAsksADeviceThatChecksThePersonAndKeepsWhoItIs(): void
    {
        $project = UserPasskey::project();

        $options = UserPasskey::options(UserPasskey::of($project, $project->signIn())->askToAdd());

        self::assertSame(
            ['requireResidentKey' => true, 'userVerification' => 'required', 'residentKey' => 'required'],
            $options['authenticatorSelection'] ?? [],
        );
        self::assertSame(
            [['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]],
            $options['pubKeyCredParams'] ?? [],
        );
        self::assertSame(['none', 300_000], [$options['attestation'] ?? '', $options['timeout'] ?? 0]);
    }

    /** A device shows its passkeys to whoever holds it. */
    public function testGivesTheDeviceANameAndNotTheIdentifierOfTheUser(): void
    {
        $project = UserPasskey::project();

        $options = UserPasskey::options(UserPasskey::of($project, $project->signIn())->askToAdd());

        $userId = Json::text($project->column('SELECT id FROM users')[0] ?? '');
        $handle = rtrim(strtr(base64_encode(hash('sha256', "passkey {$userId}", true)), '+/', '-_'), '=');
        $user = ['id' => $handle, 'name' => AuthProject::EMAIL, 'displayName' => AuthProject::EMAIL];
        self::assertSame($user, $options['user'] ?? []);
    }

    public function testNamesAUserByTheEmailBeforeThePhone(): void
    {
        $project = self::projectWithPhones();
        $user = UserIdToken::of($project);
        $token = $user->openSession();
        self::addPhone($project, $token);

        $asked = UserPasskey::of($project, $user->openSession())->askToAdd();

        self::assertSame('tom@gmail.com', self::nameOf($asked));
    }

    public function testNamesAUserWithoutEmailByThePhone(): void
    {
        $project = self::projectWithPhones();
        $user = UserIdToken::of($project, ['email' => null] + UserIdToken::GOOGLE);
        $token = $user->openSession();
        $before = UserPasskey::of($project, $token)->askToAdd();
        self::addPhone($project, $token);

        $after = UserPasskey::of($project, $user->openSession())->askToAdd();

        $userId = $project->column('SELECT user_id FROM account_links')[0] ?? '';
        self::assertSame([$userId, UserPhone::IVORIAN], [self::nameOf($before), self::nameOf($after)]);
    }

    public function testNamesThePasskeysThatTheDeviceMustNotReplace(): void
    {
        $project = UserPasskey::project();
        $passkey = UserPasskey::addedTo($project, $project->signIn());

        $options = UserPasskey::options($passkey->askToAdd());

        $id = rtrim(strtr(base64_encode($passkey->device->id), '+/', '-_'), '=');
        $known = [['type' => 'public-key', 'id' => $id, 'transports' => ['internal']]];
        self::assertSame($known, $options['excludeCredentials'] ?? []);
    }

    private static function projectWithPhones(): AuthProject
    {
        $folder = UserIdToken::folder('google-and-devices');
        unlink("{$folder}/src/Notifications/Infrastructure/Channels.php");

        return new AuthProject(UserIdToken::SETTINGS, $folder);
    }

    private static function addPhone(AuthProject $project, string $token): void
    {
        $phone = new UserPhone($project);
        $phone->confirm($token, $phone->receiveCode('/v1/phone/change', $token));
        $project->clock->advance('1 second');
    }

    private static function nameOf(TestAnswer $asked): mixed
    {
        return ((array) (UserPasskey::options($asked)['user'] ?? []))['name'] ?? '';
    }
}
