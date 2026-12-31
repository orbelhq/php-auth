<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Authenticators;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\Testing\TestAnswer;

/** The authenticator application on the phone of Ada. */
final readonly class UserApp
{
    private function __construct(private AuthProject $project, public string $secret, public TestAnswer $added) {}

    public static function addedTo(AuthProject $project, string $enrollmentCode = ''): self
    {
        $added = $project->post('/v1/authenticators', [
            'mfaToken' => self::firstProof($project),
            'enrollmentCode' => $enrollmentCode,
        ]);

        return new self($project, Json::text($added->body['secret'] ?? ''), $added);
    }

    /** The same phone, when another server answers it. */
    public function on(AuthProject $server): self
    {
        return new self($server, $this->secret, $this->added);
    }

    /** @return string the token of a sign in that waits, after a right password */
    public static function firstProof(AuthProject $project): string
    {
        $fields = ['email' => AuthProject::EMAIL, 'password' => AuthProject::PASSWORD];

        return Json::text($project->post('/v1/sessions', $fields)->body['mfaToken'] ?? '');
    }

    /** @return string what the application shows, some steps of 30 seconds before or after now */
    public function code(int $steps = 0): string
    {
        $step = intdiv($this->project->clock->now()->getTimestamp(), 30) + $steps;
        $hash = hash_hmac('sha1', pack('J', $step), $this->key());
        $number = hexdec(substr($hash, (int) hexdec($hash[39]) * 2, 8)) & 0x7FFFFFFF;

        return sprintf('%06d', $number % 1_000_000);
    }

    /** @return string the bytes of the secret */
    public function key(): string
    {
        $letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $five = static fn(string $letter): string => sprintf('%05b', (int) strpos($letters, $letter));
        $bytes = str_split(implode('', array_map($five, str_split($this->secret))), 8);

        return implode('', array_map(static fn(string $byte): string => pack('C', bindec($byte)), $bytes));
    }

    /** @return list<string> */
    public function recoveryCodes(): array
    {
        $codes = $this->added->body['recoveryCodes'] ?? [];

        return is_array($codes) ? array_values(array_map(Json::text(...), $codes)) : [];
    }

    public function recoveryCode(int $place = 0): string
    {
        return $this->recoveryCodes()[$place] ?? '';
    }

    /** Gives the password, then this code. */
    public function signIn(string $code): TestAnswer
    {
        return $this->project->post('/v1/mfa-sessions', [
            'mfaToken' => self::firstProof($this->project),
            'code' => $code,
        ]);
    }

    /** @return string the token of the session */
    public function openSession(): string
    {
        return Json::text($this->signIn($this->code())->body['token'] ?? '');
    }
}
