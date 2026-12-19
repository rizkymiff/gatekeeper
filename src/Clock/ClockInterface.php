<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Clock;

use DateTimeImmutable;

interface ClockInterface
{
    public function now(): DateTimeImmutable;
}
