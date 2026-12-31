<?php

declare(strict_types=1);

namespace App\Tests\Users;

use App\Users\Application\CreateUser;
use App\Users\Application\TemporaryPasswordView;
use App\Users\Domain\UserId;
use LogicException;
use Orbel\Testing\TestAnswer;
use Orbel\Testing\TestProject;

/** A user that the team created, and who signs in as a client of the API does. */
final class Ada
{
    public const string EMAIL = 'ada@example.com';

    public const string PASSWORD = 'violet-harbour-42';

    private ?AuthenticatorApp $app = null;

    private function __construct(
        private readonly TestProject $api,
        public readonly UserId $id,
        public readonly string $temporaryPassword,
    ) {}

    public static function createdIn(TestProject $api): self
    {
        $created = self::shown($api->run(CreateUser::class, email: self::EMAIL));

        return new self($api, $created->id, $created->temporaryPassword);
    }

    public static function withPasswordIn(TestProject $api): self
    {
        $ada = self::createdIn($api);
        $ada->signIn($ada->temporaryPassword, ['newPassword' => self::PASSWORD]);
        self::leaveThisMoment($api);

        return $ada;
    }

    /** When all the sessions of a user end, a sign in of the very same moment would end too. */
    public static function leaveThisMoment(TestProject $api): void
    {
        $api->advanceClock('1 second');
    }

    public static function shown(mixed $view): TemporaryPasswordView
    {
        return $view instanceof TemporaryPasswordView ? $view : throw new LogicException('No password was shown.');
    }

    /** @param array<string, string> $more */
    public function signIn(string $password, array $more = []): TestAnswer
    {
        $answer = $this->api->post('/v1/sessions', $more + ['email' => self::EMAIL, 'password' => $password]);

        return $answer->status === 202 ? $this->giveSecondProof($answer->body) : $answer;
    }

    /**
     * Only in a project that asks for the MFA. The first time, she adds her application.
     *
     * @param array<mixed> $step
     */
    private function giveSecondProof(array $step): TestAnswer
    {
        $fields = ['mfaToken' => $step['mfaToken'] ?? ''];
        $this->app ??= new AuthenticatorApp($this->api->post('/v1/authenticators', $fields)->body);

        return $this->api->post('/v1/mfa-sessions', ['code' => $this->app->nextCode($step), ...$fields]);
    }

    public function openSessions(): int
    {
        $items = $this->api->as($this->id->value)->get('/v1/sessions')->body['items'] ?? null;

        return is_array($items) ? count($items) : throw new LogicException('No list of sessions.');
    }
}
