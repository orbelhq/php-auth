<?php

declare(strict_types=1);

namespace Orbel\SignIn\Tests;

/** What a person sends back after the message. */
final readonly class EmailedCode
{
    public function __construct(private string $requestId, private string $digits) {}

    /** @return array<string, string> */
    public function fields(): array
    {
        return ['id' => $this->requestId, 'code' => $this->digits];
    }

    public function withWrongDigits(): self
    {
        return new self($this->requestId, $this->digits === '12345678' ? '87654321' : '12345678');
    }
}
