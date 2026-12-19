<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Clock;

use DateTimeImmutable;

final readonly class SystemClock implements ClockInterface
{
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('now');
    }
}
