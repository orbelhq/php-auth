<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Otps;

use Orbel\Security\UserProvider;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\ForgivingUsers;
use PHPUnit\Framework\TestCase;

final class OtpLimitsTest extends TestCase
{
    public function testLetsOneAddressAskTenCodesForOneEmail(): void
    {
        $project = new AuthProject();

        self::assertSame(10, self::accepted($project, 11, static fn(int $try): string => '203.0.113.7'));
        self::assertSame(202, self::ask($project, '203.0.113.7', 'tom@example.com'));
        $project->clock->advance('1 hour');
        self::assertSame(202, self::ask($project, '203.0.113.7', AuthProject::EMAIL));
    }

    public function testCountsAllTheAddressesThatSendACodeTogether(): void
    {
        $project = new AuthProject();
        self::accepted($project, 10, static fn(int $try): string => '203.0.113.7');

        $answer = $project->post('/v1/password/forgot', ['email' => ' ADA@example.com']);

        self::assertSame([429, 'too_many_requests'], [$answer->status, $answer->code]);
    }

    public function testSendsFiftyCodesToOneEmail(): void
    {
        $project = new AuthProject();

        self::assertSame(50, self::accepted($project, 51, static fn(int $try): string => "198.51.100.{$try}"));
    }

    public function testSendsFiftyCodesToOneUserWhateverTheSpelling(): void
    {
        $project = new AuthProject(objects: [UserProvider::class => new ForgivingUsers()]);

        $statuses = array_map(
            static fn(int $try): int => self::ask($project, "198.51.100.{$try}", "ada+{$try}@example.com"),
            range(1, 51),
        );

        self::assertSame([202], array_values(array_unique($statuses)));
        self::assertSame(50, substr_count($project->messages(), 'to: ada@example.com'));
        self::assertSame(1, $project->logs->count('excess_rate_limit_exceeded'));
    }

    public function testLetsOneAddressAskForThirtyEmails(): void
    {
        self::assertSame([202, 429], self::askForManyEmails(new AuthProject(), 30));
    }

    public function testReadsTheLimitOfOneAddress(): void
    {
        self::assertSame([202, 429], self::askForManyEmails(new AuthProject(['OTPS_PER_IP' => '3']), 3));
    }

    public function testCountsNothingAgainstAnEmailWhenTheCallerIsOverItsOwnLimit(): void
    {
        $project = new AuthProject();
        self::accepted($project, 60, static fn(int $try): string => '198.51.100.1');

        self::assertSame(202, self::ask($project, '203.0.113.7', AuthProject::EMAIL));
    }

    /** @return list<int> the statuses of the last one that is accepted, and of the next one */
    private static function askForManyEmails(AuthProject $project, int $accepted): array
    {
        $statuses = array_map(
            static fn(int $number): int => self::ask($project, '203.0.113.7', "guest{$number}@example.com"),
            range(1, $accepted + 1),
        );

        return array_slice($statuses, -2);
    }

    /** @param callable(int): string $address gives the one of each try */
    private static function accepted(AuthProject $project, int $tries, callable $address): int
    {
        $statuses = array_map(
            static fn(int $try): int => self::ask($project, $address($try), AuthProject::EMAIL),
            range(1, $tries),
        );

        return array_count_values($statuses)[202] ?? 0;
    }

    private static function ask(AuthProject $project, string $address, string $email): int
    {
        return $project->postFrom($address, '/v1/otps', ['email' => $email])->status;
    }
}
