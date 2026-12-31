<?php

declare(strict_types=1);

namespace Orbel\SignIn;

use LogicException;
use Orbel\Composition\Package\DeclaredFile;
use Orbel\SignIn\Authenticators\SecondProof;
use Orbel\SignIn\IdTokens\IdToken;
use Orbel\SignIn\Otps\EmailOtp;
use Orbel\SignIn\Phones\EmailAndSmsOtp;
use Orbel\SignIn\Phones\SmsOtp;

/**
 * What a project writes in its file `SignInMethods.php`.
 *
 * @internal
 */
final class SignInMethods
{
    private const array SHARED = ['emailOtp', 'smsOtp', 'google', 'apple'];

    /** `SignInMethod::emailOtp()` is a whole instruction, so it finds here the file that is open. */
    private static ?self $open = null;

    /** @var array<string, SignInWay> by the name of the line */
    private array $ways = [];

    /** @var ?SecondProof null when the project asks no second proof */
    public private(set) ?SecondProof $secondProof = null;

    public static function in(?DeclaredFile $file): self
    {
        $reading = new self();
        self::$open = $reading;

        try {
            $file?->run();
        } finally {
            self::$open = null;
        }

        return $reading;
    }

    public static function add(string $name, SignInWay $way): self
    {
        $file = self::$open ?? throw new LogicException(
            "SignInMethod::{$name}() is written in src/<Domain>/EntryPoints/SignInMethods.php (J20).",
        );

        if (isset($file->ways[$name])) {
            throw new LogicException("SignInMethods.php holds SignInMethod::{$name}() twice. Delete one (J22).");
        }

        $file->ways[$name] = $way;

        return $file;
    }

    public static function askMfa(): SecondProof
    {
        $secondProof = new SecondProof();
        self::add('mfa', $secondProof)->secondProof = $secondProof;

        return $secondProof;
    }

    /** Whether the project has this line, such as `emailOtp`. */
    public function has(string $name): bool
    {
        return isset($this->ways[$name]);
    }

    /** @return list<SignInWay> two lines that share their addresses count as one */
    public function all(): array
    {
        $others = array_diff_key($this->ways, array_flip(self::SHARED));

        return [...$this->otps(), ...$this->idTokens(), ...array_values($others)];
    }

    /** @return list<SignInWay> */
    private function otps(): array
    {
        [$email, $sms] = [$this->ways['emailOtp'] ?? null, $this->ways['smsOtp'] ?? null];

        return $email instanceof EmailOtp && $sms instanceof SmsOtp
            ? [new EmailAndSmsOtp($email, $sms)]
            : array_values(array_filter([$email, $sms]));
    }

    /** @return list<SignInWay> */
    private function idTokens(): array
    {
        [$google, $apple] = [$this->ways['google'] ?? null, $this->ways['apple'] ?? null];

        return $google instanceof IdToken && $apple instanceof IdToken
            ? [$google->with($apple)]
            : array_values(array_filter([$google, $apple]));
    }
}
