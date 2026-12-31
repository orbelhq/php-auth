<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\Phones;

use Orbel\SignIn\Tests\AuthProject;
use Orbel\SignIn\Tests\EmailedCode;
use Orbel\SignIn\Tests\WitnessFolder;
use Orbel\Testing\TestAnswer;

/** The phone of Ada, or the one that she wants. */
final readonly class UserPhone
{
    public const string IVORIAN = '+2250123456789';

    public const string CANADIAN = '+14165550123';

    public function __construct(private AuthProject $project, public string $number = self::IVORIAN) {}

    /** Without a company, a developer reads the SMS in the terminal. */
    public static function projectWithSms(string $lines = ''): AuthProject
    {
        $folder = WitnessFolder::of('sms');
        unlink("{$folder}/src/Notifications/Infrastructure/Channels.php");

        if ($lines !== '') {
            file_put_contents("{$folder}/src/Users/EntryPoints/SignInMethods.php", "<?php\n\n{$lines}\n");
        }

        return new AuthProject(folder: $folder);
    }

    /** The first right code of an email or of a phone creates its account. */
    public static function projectWithNewAccounts(): AuthProject
    {
        $folder = WitnessFolder::of('sms');
        WitnessFolder::change($folder, 'new-accounts');
        unlink("{$folder}/src/Notifications/Infrastructure/Channels.php");

        return new AuthProject(folder: $folder);
    }

    public static function addedTo(AuthProject $project, string $number = self::IVORIAN): self
    {
        $phone = new self($project, $number);
        $phone->confirm($token = $project->signIn(), $phone->receiveCode('/v1/phone/change', $token));
        $project->clock->advance('1 second');

        return $phone;
    }

    public function askFor(string $address = '/v1/otps', string $token = ''): TestAnswer
    {
        return $this->project->post($address, ['phone' => $this->number], $token);
    }

    public function receiveCode(string $address = '/v1/otps', string $token = ''): EmailedCode
    {
        return $this->project->receiveCodeOf($this->askFor($address, $token));
    }

    public function confirm(string $token, EmailedCode $code): TestAnswer
    {
        return $this->project->post('/v1/phone/confirm', $code->fields(), $token);
    }

    public function signIn(EmailedCode $code): TestAnswer
    {
        return $this->project->post('/v1/otp-sessions', $code->fields());
    }
}
