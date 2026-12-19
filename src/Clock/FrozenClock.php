<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Clock;

use DateTimeImmutable;

final class FrozenClock implements ClockInterface
{
    public function __construct(
        private DateTimeImmutable $now,
    ) {
    }

    public function now(): DateTimeImmutable
    {
        return $this->now;
    }

    public function advance(int $seconds): void
    {
        $this->now = $this->now->modify(sprintf('%+d seconds', $seconds));
    }

    public function set(DateTimeImmutable $now): void
    {
        $this->now = $now;
    }
}
