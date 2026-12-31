<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use Orbel\SignIn\Tests\AuthProject;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class ConfirmPhoneTest extends TestCase
{
    private const string OTHER_EMAIL = 'tom@example.com';

    public function testGivesThePhoneToTheUserWhoReadTheCode(): void
    {
        $project = UserPhone::projectWithSms();
        $phone = new UserPhone($project);
        $token = $project->signIn();

        $confirmed = $phone->confirm($token, $phone->receiveCode('/v1/phone/change', $token));

        self::assertSame(204, $confirmed->status);
        self::assertSame([UserPhone::IVORIAN], $project->column('SELECT phone FROM user_phones'));
    }

    public function testAcceptsACodeOnce(): void
    {
        $project = UserPhone::projectWithSms();
        $phone = new UserPhone($project);
        $token = $project->signIn();
        $code = $phone->receiveCode('/v1/phone/change', $token);
        $phone->confirm($token, $code);
        $project->clock->advance('1 second');

        self::assertSame('wrong_code', $phone->confirm($project->signIn(), $code)->code);
    }

    public function testRefusesTheCodeOfSomebodyElse(): void
    {
        $project = UserPhone::projectWithSms();
        $phone = new UserPhone($project);
        $code = $phone->receiveCode('/v1/phone/change', $project->signIn());

        self::assertSame('wrong_code', $phone->confirm(self::signInAsTom($project), $code)->code);
    }

    public function testRefusesACodeToSignIn(): void
    {
        $project = UserPhone::projectWithSms();
        $phone = UserPhone::addedTo($project);

        self::assertSame('wrong_code', $phone->confirm($project->signIn(), $phone->receiveCode())->code);
    }

    public function testRefusesThePhoneOfAnotherUserOnlyOnceTheCodeComesBack(): void
    {
        $project = UserPhone::projectWithSms();
        $phone = UserPhone::addedTo($project);
        $tom = self::signInAsTom($project);
        $code = $phone->receiveCode('/v1/phone/change', $tom);

        $refused = $phone->confirm($tom, $code);

        self::assertSame([409, 'phone_taken'], [$refused->status, $refused->code]);
        self::assertSame(201, $phone->signIn($phone->receiveCode())->status);
    }

    public function testEndsTheSessionsAndTellsTheOldPhone(): void
    {
        $project = UserPhone::projectWithSms();
        UserPhone::addedTo($project);
        $token = $project->signIn();
        $project->clock->advance('1 second');
        $new = new UserPhone($project, UserPhone::CANADIAN);
        $new->confirm($token, $new->receiveCode('/v1/phone/change', $token));

        $message = $project->messages();

        self::assertStringContainsString('now has another phone', $message);
        self::assertStringContainsString(UserPhone::IVORIAN, $message);
        self::assertSame(401, $new->askFor('/v1/phone/change', $token)->status);
    }

    public function testReplacesAPhoneThatItsCountryNoLongerHas(): void
    {
        $project = UserPhone::projectWithSms();
        UserPhone::addedTo($project);
        $project->change("UPDATE user_phones SET phone = '+22501234567'");

        UserPhone::addedTo($project, UserPhone::CANADIAN);

        self::assertSame([UserPhone::CANADIAN], $project->column('SELECT phone FROM user_phones'));
    }

    public function testStillTellsTheOldPhoneTheNextDay(): void
    {
        $project = UserPhone::projectWithSms();
        UserPhone::addedTo($project);
        $token = $project->signIn();
        $new = new UserPhone($project, UserPhone::CANADIAN);
        $new->confirm($token, $new->receiveCode('/v1/phone/change', $token));
        $project->clock->advance('24 hours');

        self::assertStringContainsString('now has another phone', $project->messages());
    }

    #[TestWith([UserPhone::IVORIAN], 'the same phone')]
    #[TestWith([UserPhone::CANADIAN], 'another one, from a country that the project no longer serves')]
    public function testTellsNothingToAPhoneThatKeepsTheAccountOrCostsMore(string $new): void
    {
        $project = UserPhone::projectWithSms();
        UserPhone::addedTo($project);

        if ($new === UserPhone::CANADIAN) {
            $project->change("UPDATE user_phones SET phone = '+12015550123'");
        }

        UserPhone::addedTo($project, $new);

        self::assertStringNotContainsString('another phone', $project->messages());
    }

    /** @param array<string, string> $fields */
    #[TestWith(['/v1/phone/change', ['phone' => UserPhone::IVORIAN]], 'to ask')]
    #[TestWith(['/v1/phone/confirm', ['id' => 'one', 'code' => '12345678']], 'to confirm')]
    public function testAsksARecentSignIn(string $address, array $fields): void
    {
        $project = UserPhone::projectWithSms();
        $token = $project->signIn();
        $project->clock->advance('10 minutes');

        self::assertSame('recent_login_required', $project->post($address, $fields, $token)->code);
    }

    private static function signInAsTom(AuthProject $project): string
    {
        $project->post('/v1/users', ['email' => self::OTHER_EMAIL, 'password' => AuthProject::PASSWORD]);

        return $project->signIn(email: self::OTHER_EMAIL);
    }
}
