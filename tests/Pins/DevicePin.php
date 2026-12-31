<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Pins;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\Testing\TestAnswer;

/** What a device keeps, and the PIN that its owner knows. */
final readonly class DevicePin
{
    public const string DIGITS = '48261739';

    private function __construct(private AuthProject $project, public string $id, public string $key) {}

    public static function addedTo(AuthProject $project, string $token): self
    {
        $added = $project->post('/v1/pins', ['pin' => self::DIGITS], $token);

        return new self($project, Json::text($added->body['id'] ?? ''), Json::text($added->body['deviceKey'] ?? ''));
    }

    public function signIn(string $digits = self::DIGITS): TestAnswer
    {
        return $this->project->post('/v1/pin-sessions', ['deviceKey' => $this->key, 'pin' => $digits]);
    }

    public function giveWrongDigits(int $times): void
    {
        for ($try = 1; $try <= $times; $try++) {
            $this->signIn('48261738');
        }
    }
}
