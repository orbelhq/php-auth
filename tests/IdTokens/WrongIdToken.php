<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Firebase\JWT\JWT;
use Orbel\Application\Json;

/** What a stranger can sign, or not sign. */
enum WrongIdToken: string
{
    case ForgedSignature = 'signed by somebody else with the same name of a key';
    case UnknownKey = 'signed by a key that nobody published';
    case PublicKeyAsSecret = 'whose secret is the public key';
    case WithoutSignature = 'without a signature';
    case NoToken = 'that is no token';

    /** @return iterable<string, array{self}> */
    public static function all(): iterable
    {
        foreach (self::cases() as $case) {
            yield "a token {$case->value}" => [$case];
        }
    }

    /** @return iterable<string, array{array<string, mixed>}> what the company signs, and never for this project now */
    public static function claims(): iterable
    {
        yield 'for another application' => [['aud' => 'com.example.other']];
        yield 'for several applications' => [['aud' => [UserIdToken::GOOGLE['aud'], 'com.example.other']]];
        yield 'for an application that only Apple knows' => [['aud' => UserIdToken::APPLE['aud']]];
        yield 'from somebody else' => [['iss' => 'https://accounts.example.com']];
        yield 'that ended' => [['iat' => time() - 3_600, 'exp' => time() - 120]];
        yield 'without an end' => [['exp' => null]];
        yield 'signed in the future' => [['iat' => time() + 600]];
        yield 'that names nobody' => [['sub' => '']];
        yield 'without a nonce' => [['nonce' => null]];
        yield 'with an invented nonce' => [['nonce' => str_repeat('a', 64)]];
        yield 'whose email is a number' => [['email' => 7]];
    }

    public function of(UserIdToken $user): string
    {
        return match ($this) {
            self::ForgedSignature => $user->signedBy(new PlayedCompany())->token(),
            self::UnknownKey => $user->signedBy(new PlayedCompany('key-2'))->token(),
            self::PublicKeyAsSecret => JWT::encode($user->claims(), $user->company->publicKey(), 'HS256', 'key-1'),
            self::WithoutSignature => self::withoutSignature($user->claims()),
            self::NoToken => 'hello',
        };
    }

    /** @param array<string, mixed> $claims */
    private static function withoutSignature(array $claims): string
    {
        $parts = ['{"alg":"none","typ":"JWT","kid":"key-1"}', Json::text($claims), ''];

        return implode('.', array_map(JWT::urlsafeB64Encode(...), $parts));
    }
}
