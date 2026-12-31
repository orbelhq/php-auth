<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Pins;

use Orbel\Application\Caller;
use Orbel\Clock\SystemClock;
use Orbel\Security\WrongCredentials;
use Orbel\SignIn\Pins\AddPin;
use Orbel\SignIn\Pins\AddPinInput;
use Orbel\SignIn\Pins\Pins;
use Orbel\SignIn\Tests\AuthDatabase;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
final class AddPinTest extends TestCase
{
    #[TestWith(['482', 422], '3 digits')]
    #[TestWith(['4826', 201], '4 digits')]
    #[TestWith(['48261739', 201], '8 digits')]
    #[TestWith(['482617395', 422], '9 digits')]
    #[TestWith(['', 422], 'nothing')]
    #[TestWith(['48b1', 422], 'a letter')]
    #[TestWith(["4826\n", 422], 'a new line')]
    #[TestWith(['7777', 422], 'the same digit')]
    #[TestWith(['7787', 201], 'almost the same digit')]
    #[TestWith(['3456', 422], 'in order')]
    #[TestWith(['9876', 422], 'in reverse order')]
    public function testRefusesAPinThatIsEasyToGuess(string $digits, int $status): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('pins'));

        $answer = $project->post('/v1/pins', ['pin' => $digits], $project->signIn());

        self::assertSame([$status, $status === 422 ? 'weak_pin' : ''], [$answer->status, $answer->code]);
    }

    public function testAsksARecentSignInThatIsNotAPin(): void
    {
        $project = new AuthProject(folder: WitnessFolder::of('pins'));
        $token = $project->signIn();
        $weak = DevicePin::addedTo($project, $token)->signIn()->body['token'] ?? '';
        self::assertIsString($weak);

        self::assertSame('recent_login_required', $project->post('/v1/pins', ['pin' => '4826'], $weak)->code);
        $project->clock->advance('10 minutes');
        self::assertSame('recent_login_required', $project->post('/v1/pins', ['pin' => '4826'], $token)->code);
    }

    /** Somebody else holds the old session, and would keep a way in. */
    public function testRefusesARequestThatBeganBeforeTheEndOfTheSessions(): void
    {
        $database = new AuthDatabase(new AuthProject(folder: WitnessFolder::of('pins')));
        $sessions = $database->sessionsFor(AddPin::class);
        $caller = new Caller(new SystemClock()->now(), 'ada');
        $database->transaction->run(static fn() => $sessions->endAll('ada'));
        $add = new AddPin(new Pins($database->transaction, isMfaAsked: false), $sessions);
        $input = new AddPinInput();
        $input->pin = DevicePin::DIGITS;

        $this->expectException(WrongCredentials::class);

        $database->transaction->run(static fn() => $add->run($caller, $input));
    }
}
