<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Passkeys;

use Closure;
use Orbel\Application\Json;
use Orbel\SignIn\Passkeys\AddPasskeyInput;
use Orbel\SignIn\Passkeys\PasskeyChallengeId;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use Orbel\Testing\TestAnswer;

/** What the browser and the device of a user do. */
final readonly class UserPasskey
{
    public const string DOMAIN = 'example.com';

    public const string NAME = 'Phone of Ada';

    public const array SETTINGS = ['PASSKEY_DOMAIN' => self::DOMAIN];

    private function __construct(
        private AuthProject $project,
        private string $token,
        public Device $device = new Device(),
    ) {}

    /** @param array<string, string> $settings */
    public static function project(array $settings = self::SETTINGS): AuthProject
    {
        return new AuthProject($settings, WitnessFolder::of('passkeys'));
    }

    /** A new device, of the user who has this token. */
    public static function of(AuthProject $project, string $token): self
    {
        return new self($project, $token);
    }

    public static function addedTo(AuthProject $project, string $token): self
    {
        $passkey = self::of($project, $token);
        $passkey->add();

        return $passkey;
    }

    /** @return self the same user, with another device */
    public function on(Device $device): self
    {
        $device->userHandle = $this->device->userHandle;

        return new self($this->project, $this->token, $device);
    }

    /** @return self the same device, once the project changed or in the hands of another user */
    public function to(AuthProject $project, string $token): self
    {
        return new self($project, $token, $this->device);
    }

    /** @param ?Closure(Ceremony): mixed $change what an honest browser or device never does */
    public function add(?Closure $change = null): TestAnswer
    {
        return $this->send($this->askToAdd(), $change);
    }

    public function askToAdd(): TestAnswer
    {
        return $this->project->post('/v1/passkey-registrations', token: $this->token);
    }

    /** @param ?Closure(Ceremony): mixed $change */
    public function send(TestAnswer $asked, ?Closure $change = null): TestAnswer
    {
        return $this->project->post('/v1/passkeys', [
            'id' => $asked->body['id'] ?? '',
            'credential' => $this->create($asked, $change),
            'name' => self::NAME,
        ], $this->token);
    }

    /** @return AddPasskeyInput what the action receives */
    public function input(): AddPasskeyInput
    {
        $asked = $this->askToAdd();
        $input = new AddPasskeyInput();
        $input->id = new PasskeyChallengeId(Json::text($asked->body['id'] ?? ''));
        $input->credential = $this->create($asked);
        $input->name = self::NAME;

        return $input;
    }

    /** @param ?Closure(Ceremony): mixed $change */
    private function create(TestAnswer $asked, ?Closure $change = null): string
    {
        $options = self::options($asked);
        $challenge = self::field($options, 'challenge');
        $ceremony = new Ceremony('webauthn.create', $challenge, self::field($options, 'rp', 'id'));
        $ceremony->userHandle = self::field($options, 'user', 'id');
        $change?->__invoke($ceremony);

        return $this->device->create($ceremony);
    }

    /** @param ?Closure(Ceremony): mixed $change */
    public function signIn(?Closure $change = null): TestAnswer
    {
        return $this->answer($this->askToSignIn(), $change);
    }

    public function askToSignIn(): TestAnswer
    {
        return $this->project->post('/v1/passkey-challenges');
    }

    /** @param ?Closure(Ceremony): mixed $change */
    public function answer(TestAnswer $asked, ?Closure $change = null): TestAnswer
    {
        $options = self::options($asked);
        $ceremony = new Ceremony('webauthn.get', self::field($options, 'challenge'), self::field($options, 'rpId'));
        $change?->__invoke($ceremony);

        return $this->project->post('/v1/passkey-sessions', [
            'id' => $asked->body['id'] ?? '',
            'credential' => $this->device->sign($ceremony),
        ]);
    }

    /** As if the request that arrived was the right one. */
    public static function signRightly(Ceremony $ceremony): void
    {
        [$ceremony->domain, $ceremony->origin] = [self::DOMAIN, 'https://' . self::DOMAIN];
    }

    /** @return array<mixed> */
    public static function options(TestAnswer $asked): array
    {
        $options = json_decode(Json::text($asked->body['options'] ?? '{}'), true);

        return is_array($options) ? $options : [];
    }

    /** @param array<mixed> $options */
    private static function field(array $options, string ...$names): string
    {
        $value = $options;

        foreach ($names as $name) {
            $value = is_array($value) ? $value[$name] ?? '' : '';
        }

        return Json::text($value);
    }
}
