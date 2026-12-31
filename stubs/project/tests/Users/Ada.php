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
final readonly class Ada
{
    public const string EMAIL = 'ada@example.com';

    public const string PASSWORD = 'violet-harbour-42';

    private function __construct(private TestProject $api, public UserId $id, public string $temporaryPassword) {}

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
        return $this->api->post('/v1/sessions', ['email' => self::EMAIL, 'password' => $password] + $more);
    }

    public function openSessions(): int
    {
        $items = $this->api->as($this->id->value)->get('/v1/sessions')->body['items'] ?? null;

        return is_array($items) ? count($items) : throw new LogicException('No list of sessions.');
    }
}
