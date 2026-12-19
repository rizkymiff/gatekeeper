<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\CodeIgniter4;

use CodeIgniter\Cache\CacheInterface;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use Throwable;

final readonly class CodeIgniterCacheReplayStore implements ReplayStoreInterface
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
            if ($this->cache->get($this->seenKey($key)) !== null) {
                return false;
            }

            if ($this->cache->get($this->lockKey($key)) !== null) {
                return false;
            }

            if (!$this->cache->save($this->lockKey($key), 1, max(1, $ttlSeconds))) {
                throw new ReplayStoreException('Failed to write in-flight lock to CodeIgniter cache.');
            }

            return true;
        } catch (ReplayStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ReplayStoreException('CodeIgniter replay store error during acquireLock: ' . $e->getMessage(), 0, $e);
        }
    }

    public function commit(string $key, int $ttlSeconds): void
    {
        try {
            if (!$this->cache->save($this->seenKey($key), 1, max(1, $ttlSeconds))) {
                throw new ReplayStoreException('Failed to commit replay key to CodeIgniter cache.');
            }
        } catch (ReplayStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ReplayStoreException('CodeIgniter replay store error during commit: ' . $e->getMessage(), 0, $e);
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
            throw new ReplayStoreException('CodeIgniter replay store error during releaseLock: ' . $e->getMessage(), 0, $e);
        }
    }

    public function has(string $key): bool
    {
        try {
            return $this->cache->get($this->seenKey($key)) !== null;
        } catch (Throwable $e) {
            throw new ReplayStoreException('CodeIgniter replay store error during has: ' . $e->getMessage(), 0, $e);
        }
    }

    public function forget(string $key): void
    {
        try {
            $this->cache->delete($this->seenKey($key));
            $this->cache->delete($this->lockKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('CodeIgniter replay store error during forget: ' . $e->getMessage(), 0, $e);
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
