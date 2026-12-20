<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Replay;

use RizkyMiff\Gatekeeper\Clock\ClockInterface;
use RizkyMiff\Gatekeeper\Clock\SystemClock;

final class InMemoryReplayStore implements ReplayStoreInterface
{
    private readonly ClockInterface $clock;

    /** @var array<string, int> key => expiresAt unix timestamp */
    private array $seen = [];

    /** @var array<string, int> key => expiresAt unix timestamp */
    private array $locks = [];

    public function __construct(?ClockInterface $clock = null)
    {
        $this->clock = $clock ?? new SystemClock();
    }

    public function acquireLock(string $key, int $ttlSeconds): bool
    {
        $now = $this->clock->now()->getTimestamp();
        $this->purgeExpiredKey($key, $now);

        if (isset($this->seen[$key]) || isset($this->locks[$key])) {
            return false;
        }

        $this->locks[$key] = $now + max(1, $ttlSeconds);

        return true;
    }

    public function commit(string $key, int $ttlSeconds): void
    {
        $now = $this->clock->now()->getTimestamp();
        if (count($this->seen) > 1000) {
            foreach ($this->seen as $seenKey => $expiresAt) {
                if ($expiresAt <= $now) {
                    unset($this->seen[$seenKey]);
                }
            }
        }
        $this->seen[$key] = $now + max(1, $ttlSeconds);
        unset($this->locks[$key]);
    }

    public function releaseLock(string $key): void
    {
        unset($this->locks[$key]);
    }

    public function has(string $key): bool
    {
        $now = $this->clock->now()->getTimestamp();
        $this->purgeExpiredKey($key, $now);

        return isset($this->seen[$key]);
    }

    public function forget(string $key): void
    {
        unset($this->seen[$key], $this->locks[$key]);
    }

    public function clear(): void
    {
        $this->seen = [];
        $this->locks = [];
    }

    private function purgeExpiredKey(string $key, int $now): void
    {
        if (isset($this->seen[$key]) && $this->seen[$key] <= $now) {
            unset($this->seen[$key]);
        }

        if (isset($this->locks[$key]) && $this->locks[$key] <= $now) {
            unset($this->locks[$key]);
        }
    }
}
