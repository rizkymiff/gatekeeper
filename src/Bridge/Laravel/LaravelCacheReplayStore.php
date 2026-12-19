<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Laravel;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use Throwable;

/**
 * Octane-safe replay store backed by Laravel Cache.
 * When constructed with CacheFactory, resolves the cache store lazily per operation
 * so no stale repository state is retained across Octane worker requests.
 */
final readonly class LaravelCacheReplayStore implements ReplayStoreInterface
{
    public function __construct(
        private CacheFactory|CacheRepository $cache,
        private ?string $store = null,
        private string $prefix = 'gatekeeper:',
    ) {
    }

    public function acquireLock(string $key, int $ttlSeconds): bool
    {
        try {
            $repo = $this->repository();
            if (!$repo->add($this->lockKey($key), 1, max(1, $ttlSeconds))) {
                return false;
            }

            // Post-lock check closes the commit-vs-acquire race window with one fewer round-trip.
            if ($repo->has($this->seenKey($key))) {
                try {
                    $repo->forget($this->lockKey($key));
                } catch (Throwable) {
                }

                return false;
            }

            return true;
        } catch (Throwable $e) {
            throw new ReplayStoreException('Laravel cache replay store error during acquireLock: ' . $e->getMessage(), 0, $e);
        }
    }

    public function commit(string $key, int $ttlSeconds): void
    {
        try {
            $repo = $this->repository();
            $stored = $repo->put($this->seenKey($key), 1, max(1, $ttlSeconds));
            if (!$stored) {
                throw new ReplayStoreException('Failed to commit replay key to Laravel cache.');
            }
        } catch (ReplayStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ReplayStoreException('Laravel cache replay store error during commit: ' . $e->getMessage(), 0, $e);
        }

        try {
            $repo->forget($this->lockKey($key));
        } catch (Throwable) {
            // Best-effort lock cleanup after seen key is already committed.
        }
    }

    public function releaseLock(string $key): void
    {
        try {
            $this->repository()->forget($this->lockKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('Laravel cache replay store error during releaseLock: ' . $e->getMessage(), 0, $e);
        }
    }

    public function has(string $key): bool
    {
        try {
            return $this->repository()->has($this->seenKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('Laravel cache replay store error during has: ' . $e->getMessage(), 0, $e);
        }
    }

    public function forget(string $key): void
    {
        try {
            $repo = $this->repository();
            $repo->forget($this->seenKey($key));
            $repo->forget($this->lockKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('Laravel cache replay store error during forget: ' . $e->getMessage(), 0, $e);
        }
    }

    private function repository(): CacheRepository
    {
        if ($this->cache instanceof CacheRepository) {
            return $this->cache;
        }

        return $this->cache->store($this->store);
    }

    private function seenKey(string $key): string
    {
        return $this->prefix . 'seen:' . hash('sha256', $key);
    }

    private function lockKey(string $key): string
    {
        return $this->prefix . 'lock:' . hash('sha256', $key);
    }
}
