<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\Phones\UserPhone;
use Orbel\Testing\TestAnswer;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class RemoveAccountLinkTest extends TestCase
{
    private const array NO_EMAIL = ['email' => null] + UserIdToken::GOOGLE;

    public function testClosesThisDoor(): void
    {
        $user = UserIdToken::of(UserIdToken::project('google-for-known-users'));
        $token = $user->project->signIn();
        $user->link($token);

        self::assertSame(204, self::removeLinkOf($user->project, $token)->status);
        self::assertSame('account_not_linked', $user->signIn()->code);
    }

    public function testAsksARecentSignIn(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $token = $user->openSession();
        $user->project->clock->advance('10 minutes');

        self::assertSame('recent_login_required', self::removeLinkOf($user->project, $token)->code);
    }

    public function testRefusesTheLinkOfAnotherUser(): void
    {
        $user = UserIdToken::of(UserIdToken::project());
        $user->signIn();

        $refused = self::removeLinkOf($user->project, $user->project->signIn());

        self::assertSame([404, 'account_link_not_found'], [$refused->status, $refused->code]);
    }

    public function testKeepsTheLastDoorOfAnAccount(): void
    {
        $user = UserIdToken::of(UserIdToken::project(), self::NO_EMAIL);
        $token = $user->openSession();

        $refused = self::removeLinkOf($user->project, $token);

        self::assertSame([409, 'last_sign_in_method'], [$refused->status, $refused->code]);
        self::assertSame(201, $user->signIn()->status);
    }

    public function testLeavesAnotherLink(): void
    {
        $user = UserIdToken::of(UserIdToken::project(), self::NO_EMAIL);
        $token = $user->openSession();
        $user->with(['sub' => 'another'])->link($token);

        self::assertSame(204, self::removeLinkOf($user->project, $token)->status);
    }

    public function testLeavesACodeByEmail(): void
    {
        $user = UserIdToken::of(UserIdToken::project());

        self::assertSame(204, self::removeLinkOf($user->project, $user->openSession())->status);
    }

    public function testClosesItWithANewPassword(): void
    {
        $user = UserIdToken::of(UserIdToken::project('google-and-apple'));
        $token = $user->project->signIn();
        $user->with(['email' => null])->link($token);

        $user->project->post('/v1/password/change', ['newPassword' => 'another-harbour-43'], $token);

        self::assertSame([], $user->project->column('SELECT id FROM account_links'));
    }

    public function testAcceptsANewPasswordWithoutALink(): void
    {
        $project = UserIdToken::project();
        $token = $project->signIn();

        $changed = $project->post('/v1/password/change', ['newPassword' => 'another-harbour-43'], $token);

        self::assertSame(204, $changed->status);
    }

    /**
     * This project sends no code by email, so an email opens nothing.
     *
     * @param array<string, mixed> $claims
     */
    #[TestWith([UserIdToken::GOOGLE], 'an email')]
    #[TestWith([self::NO_EMAIL], 'nothing')]
    public function testDoesNotCountADoorThatTheProjectDoesNotHave(array $claims): void
    {
        $user = UserIdToken::of(UserIdToken::project('google-and-devices'), $claims);

        self::assertSame('last_sign_in_method', self::removeLinkOf($user->project, $user->openSession())->code);
    }

    public function testLeavesACodeBySms(): void
    {
        $user = UserIdToken::of(UserIdToken::project('google-and-devices'), self::NO_EMAIL);
        $token = $user->openSession();
        $userId = Json::text($user->project->column('SELECT id FROM users WHERE email IS NULL')[0] ?? '');
        $phone = UserPhone::IVORIAN;
        $user->project->change("INSERT INTO user_phones (user_id, phone) VALUES ('{$userId}', '{$phone}')");

        self::assertSame(204, self::removeLinkOf($user->project, $token)->status);
    }

    private static function removeLinkOf(AuthProject $project, string $token): TestAnswer
    {
        $id = Json::text($project->column('SELECT id FROM account_links ORDER BY created_at')[0] ?? '');

        return $project->delete("/v1/account-links/{$id}", $token);
    }
}
