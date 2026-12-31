<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Orbel\Application\Json;
use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\WitnessFolder;
use Orbel\Testing\TestAnswer;

/** What the application of a user does with the button of Google or of Apple. */
final readonly class UserIdToken
{
    public const array GOOGLE = [
        'iss' => 'https://accounts.google.com',
        'aud' => 'web.apps.googleusercontent.com',
        'sub' => '110169484474386276334',
        'email' => 'tom@gmail.com',
        'email_verified' => true,
    ];

    public const array APPLE = [
        'iss' => 'https://appleid.apple.com',
        'aud' => 'com.example.dinners',
        'sub' => '001999.a1b2c3.0042',
        'email' => 'tom@privaterelay.appleid.com',
        'email_verified' => 'true',
    ];

    public const array SETTINGS = [
        'GOOGLE_CLIENT_IDS' => 'web.apps.googleusercontent.com, ios.apps.googleusercontent.com',
        'APPLE_CLIENT_IDS' => 'com.example.dinners',
        'PASSKEY_DOMAIN' => 'example.com',
        'ALPHA_SMS_URL' => 'https://sms.example.com',
    ];

    /** @param array<string, mixed> $claims */
    private function __construct(
        public AuthProject $project,
        public PlayedCompany $company,
        private array $claims,
    ) {}

    /** @param array<string, string> $settings */
    public static function project(string $folder = 'google-and-apple', array $settings = []): AuthProject
    {
        return new AuthProject($settings + self::SETTINGS, self::folder($folder));
    }

    /** @return string the project, once it took from the others what `complete.sh` gives it */
    public static function folder(string $project): string
    {
        $folder = WitnessFolder::of('new-accounts');
        $taken = $project === 'google-and-devices' ? ['pins', 'sms', 'passkeys'] : [];

        foreach ([...$taken, 'google-and-apple', $project] as $layer) {
            WitnessFolder::change($folder, $layer);
        }

        return $folder;
    }

    /** @param array<string, mixed> $claims */
    public static function of(AuthProject $project, array $claims = self::GOOGLE): self
    {
        $company = new PlayedCompany();
        $company->answer();

        return new self($project, $company, $claims);
    }

    /** @param array<string, mixed> $changes a null takes the claim away */
    public function with(array $changes): self
    {
        return new self($this->project, $this->company, $changes + $this->claims);
    }

    /** @return self the same person, once the company has other keys */
    public function signedBy(PlayedCompany $company): self
    {
        return new self($this->project, $company, $this->claims);
    }

    public function askNonce(): string
    {
        return Json::text($this->project->post('/v1/id-token-nonces')->body['nonce'] ?? '');
    }

    public function token(): string
    {
        return $this->company->sign($this->claims());
    }

    /** @return array<string, mixed> with a new nonce, for an hour */
    public function claims(): array
    {
        $claims = $this->claims + ['nonce' => $this->askNonce(), 'iat' => time(), 'exp' => time() + 3_600];

        return array_filter($claims, static fn(mixed $value): bool => $value !== null);
    }

    public function signIn(string $authorizationCode = ''): TestAnswer
    {
        return $this->send($this->token(), $authorizationCode);
    }

    public function send(string $token, string $authorizationCode = ''): TestAnswer
    {
        return $this->project->post('/v1/id-token-sessions', [
            'idToken' => $token,
            'authorizationCode' => $authorizationCode,
        ]);
    }

    /** @return string the token of the session */
    public function openSession(string $authorizationCode = ''): string
    {
        return Json::text($this->signIn($authorizationCode)->body['token'] ?? '');
    }

    /** @param string $token the session that links this account */
    public function link(string $token): TestAnswer
    {
        return $this->project->post('/v1/account-links', ['idToken' => $this->token()], $token);
    }
}
