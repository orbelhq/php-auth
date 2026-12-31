<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests\IdTokens;

use Closure;
use Orbel\Application\Json;
use Orbel\Http\Client\Client;
use Orbel\Http\Client\HttpRequest;
use Orbel\Http\Client\HttpResponse;
use Override;

/** Something happens in the project while Apple prepares its token. */
final class SlowApple implements Client
{
    /** @var ?Closure(): void */
    public ?Closure $meanwhile = null;

    #[Override]
    public function send(HttpRequest $request): HttpResponse
    {
        $this->meanwhile?->__invoke();

        return new HttpResponse(200, Json::text(['refresh_token' => PlayedCompany::REFRESH_TOKEN]));
    }
}
