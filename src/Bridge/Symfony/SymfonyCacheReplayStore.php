<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Symfony;

use Psr\Cache\CacheItemPoolInterface;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\SharedLockInterface;
use Throwable;

final class SymfonyCacheReplayStore implements ReplayStoreInterface
{
    private readonly string $safePrefix;

    /** @var array<string, SharedLockInterface> */
    private array $activeLocks = [];

    public function __construct(
        private readonly CacheItemPoolInterface $pool,
        private readonly ?LockFactory $lockFactory = null,
        string $prefix = 'gatekeeper_',
    ) {
        $sanitized = preg_replace('/[^A-Za-z0-9_.]/', '_', $prefix);
        $this->safePrefix = is_string($sanitized) ? $sanitized : 'gatekeeper_';
    }

    public function acquireLock(string $key, int $ttlSeconds): bool
    {
        try {
            if ($this->lockFactory !== null) {
                $this->pruneExpiredLocks();
                $lock = $this->lockFactory->createLock($this->lockKey($key), (float) max(1, $ttlSeconds), false);
                if (!$lock->acquire(false)) {
                    return false;
                }

                // Post-lock check closes the commit-vs-acquire race window.
                if ($this->pool->hasItem($this->seenKey($key))) {
                    try {
                        $lock->release();
                    } catch (Throwable) {
                    }

                    return false;
                }

                $this->activeLocks[$key] = $lock;

                return true;
            }

            if ($this->pool->hasItem($this->seenKey($key))) {
                return false;
            }

            $lockKey = $this->lockKey($key);
            if ($this->pool->hasItem($lockKey)) {
                return false;
            }

            $item = $this->pool->getItem($lockKey);
            $item->set(1);
            $item->expiresAfter(max(1, $ttlSeconds));
            if (!$this->pool->save($item)) {
                throw new ReplayStoreException('Failed to write in-flight lock to Symfony cache pool.');
            }

            return true;
        } catch (ReplayStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ReplayStoreException('Symfony replay store error during acquireLock: ' . $e->getMessage(), 0, $e);
        }
    }

    public function commit(string $key, int $ttlSeconds): void
    {
        try {
            $item = $this->pool->getItem($this->seenKey($key));
            $item->set(1);
            $item->expiresAfter(max(1, $ttlSeconds));
            if (!$this->pool->save($item)) {
                throw new ReplayStoreException('Failed to commit replay key to Symfony cache pool.');
            }
        } catch (ReplayStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ReplayStoreException('Symfony replay store error during commit: ' . $e->getMessage(), 0, $e);
        }

        try {
            $this->releaseLock($key);
        } catch (Throwable) {
            // Best-effort lock cleanup after seen key is already committed.
        }
    }

    public function releaseLock(string $key): void
    {
        try {
            if (isset($this->activeLocks[$key])) {
                $lock = $this->activeLocks[$key];
                unset($this->activeLocks[$key]);
                $lock->release();

                return;
            }

            if ($this->lockFactory !== null) {
                return;
            }

            $this->pool->deleteItem($this->lockKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('Symfony replay store error during releaseLock: ' . $e->getMessage(), 0, $e);
        }
    }

    public function has(string $key): bool
    {
        try {
            return $this->pool->hasItem($this->seenKey($key));
        } catch (Throwable $e) {
            throw new ReplayStoreException('Symfony replay store error during has: ' . $e->getMessage(), 0, $e);
        }
    }

    public function forget(string $key): void
    {
        try {
            $this->pool->deleteItem($this->seenKey($key));
            $this->releaseLock($key);
        } catch (ReplayStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ReplayStoreException('Symfony replay store error during forget: ' . $e->getMessage(), 0, $e);
        }
    }

    private function pruneExpiredLocks(): void
    {
        foreach ($this->activeLocks as $lockKey => $lock) {
            if ($lock->isExpired()) {
                unset($this->activeLocks[$lockKey]);
            }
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
