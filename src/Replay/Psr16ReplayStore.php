<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Replay;

use Psr\SimpleCache\CacheInterface;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use Throwable;

final readonly class Psr16ReplayStore implements ReplayStoreInterface
{
    private string $safePrefix;

    public function __construct(
        private CacheInterface $cache,
        string $prefix = 'gatekeeper_',
    ) {
        $sanitized = preg_replace('/[^A-Za-z0-9_.]/', '_', $prefix);
        $this->safePrefix = is_string($sanitized) ? $sanitized : 'gatekeeper_';
    }

    public function acquireLock(string $key, int $ttlSeconds): bool
    {
        try {
            if ($this->cache->has($this->seenKey($key)) || $this->cache->has($this->lockKey($key))) {
                return false;
            }

            $stored = $this->cache->set($this->lockKey($key), 1, max(1, $ttlSeconds));
            if (!$stored) {
                throw new ReplayStoreException('Failed to write in-flight lock to PSR-16 cache.');
            }

            return true;
        } catch (ReplayStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ReplayStoreException('Replay store error during acquireLock: ' . $e->getMessage(), 0, $e);
        }
    }

    public function commit(string $key, int $ttlSeconds): void
    {
        try {
            $stored = $this->cache->set($this->seenKey($key), 1, max(1, $ttlSeconds));
            if (!$stored) {
                throw new ReplayStoreException('Failed to commit replay key to PSR-16 cache.');
            }
        } catch (ReplayStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ReplayStoreException('Replay store error during commit: ' . $e->getMessage(), 0, $e);
        }

        try {
            $this->cache->delete($this->lockKey($key));
        } catch (Throwable) {
            // Best-effort lock cleanup after seen key is already committed.
        }
    }

    public function releaseLock(string $key): void
    {
        try {
            $this->cache->delete($this->lockKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('Replay store error during releaseLock: ' . $e->getMessage(), 0, $e);
        }
    }

    public function has(string $key): bool
    {
        try {
            return $this->cache->has($this->seenKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('Replay store error during has: ' . $e->getMessage(), 0, $e);
        }
    }

    public function forget(string $key): void
    {
        try {
            $this->cache->delete($this->seenKey($key));
            $this->cache->delete($this->lockKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('Replay store error during forget: ' . $e->getMessage(), 0, $e);
        }
    }

    private function seenKey(string $key): string
    {
        return $this->safePrefix . 'seen_' . hash('sha256', $key);
    }

    private function lockKey(string $key): string
    {
        return $this->safePrefix . 'lock_' . hash('sha256', $key);
    }
}
