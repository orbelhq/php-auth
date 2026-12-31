<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Otps;

use Orbel\Security\UserProvider;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\ForgivingUsers;
use PHPUnit\Framework\TestCase;

final class SendEmailOtpTest extends TestCase
{
    public function testAnswersTheSameWhenNobodyHasThisEmail(): void
    {
        $project = new AuthProject();

        $answer = $project->post('/v1/otps', ['email' => 'nobody@example.com']);

        self::assertSame([202, ['id', 'expiresAt']], [$answer->status, array_keys($answer->body)]);
        self::assertSame('2030-01-07T12:10:00.000Z', $answer->body['expiresAt'] ?? '');
        self::assertSame('', $project->messages());
    }

    public function testAsksTheDatabaseAsMuchWhenNobodyHasThisEmail(): void
    {
        $project = new AuthProject();
        $ask = static fn(string $email): int => $project->statementsOf(
            static fn() => $project->post('/v1/otps', ['email' => $email]),
        );
        $ask('first@example.com');

        self::assertSame($ask('nobody@example.com'), $ask(AuthProject::EMAIL));
    }

    public function testWritesNoCodeInTheLogs(): void
    {
        $project = new AuthProject();

        $digits = $project->receiveCode('/v1/otps')->fields()['code'] ?? '';

        self::assertSame(8, strlen($digits));
        self::assertStringNotContainsString($digits, $project->logs->text());
    }

    public function testNamesTheServiceAndTheDuration(): void
    {
        $project = new AuthProject();
        $project->post('/v1/otps', ['email' => AuthProject::EMAIL]);

        self::assertStringMatchesFormat(
            <<<'TEXT'
                to: ada@example.com
                subject: Your code for Dinners
                text: Your code for Dinners is %d. It works for 10 minutes.

                Give it to nobody, not even to somebody who says they work for Dinners.%A
                TEXT,
            $project->messages(),
        );
    }

    public function testSendsTheCodeToTheEmailOfTheAccount(): void
    {
        $project = new AuthProject(objects: [UserProvider::class => new ForgivingUsers()]);
        $project->post('/v1/otps', ['email' => 'ädä@example.com']);

        self::assertStringStartsWith("to: ada@example.com\n", $project->messages());
    }

    public function testSendsNothingTenMinutesLater(): void
    {
        $project = new AuthProject();
        $project->post('/v1/otps', ['email' => AuthProject::EMAIL]);
        $project->clock->advance('11 minutes');

        self::assertSame('', $project->messages());
    }
}
