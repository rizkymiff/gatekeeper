<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Replay;

interface ReplayStoreInterface
{
    public function acquireLock(string $key, int $ttlSeconds): bool;

    public function commit(string $key, int $ttlSeconds): void;

    public function releaseLock(string $key): void;

    public function has(string $key): bool;

    public function forget(string $key): void;
}
