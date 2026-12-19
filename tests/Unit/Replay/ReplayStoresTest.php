<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit\Replay;

use DateInterval;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use Psr\SimpleCache\CacheInterface;
use RizkyMiff\Gatekeeper\Clock\FrozenClock;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Replay\InMemoryReplayStore;
use RizkyMiff\Gatekeeper\Replay\Psr16ReplayStore;
use RuntimeException;

final class ReplayStoresTest extends TestCase
{
    public function testInMemoryStoreLifecycleExpiryAndForget(): void
    {
        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));
        $store = new InMemoryReplayStore($clock);

        self::assertFalse($store->has('k1'));
        self::assertTrue($store->acquireLock('k1', 30));
        self::assertFalse($store->acquireLock('k1', 30));
        self::assertFalse($store->has('k1'));

        // Release lock allows retry
        $store->releaseLock('k1');
        self::assertTrue($store->acquireLock('k1', 30));

        // Lock expires after TTL
        $clock->advance(31);
        self::assertTrue($store->acquireLock('k1', 30));

        // Commit blocks subsequent lock & reports has() === true
        $store->commit('k1', 3600);
        self::assertTrue($store->has('k1'));
        self::assertFalse($store->acquireLock('k1', 30));

        // Failover escape hatch: forget() unblocks key
        $store->forget('k1');
        self::assertFalse($store->has('k1'));
        self::assertTrue($store->acquireLock('k1', 30));

        // Commit expires after replay TTL
        $store->commit('k1', 60);
        $clock->advance(61);
        self::assertFalse($store->has('k1'));

        // clear() only on InMemoryReplayStore
        $store->commit('k2', 3600);
        $store->clear();
        self::assertFalse($store->has('k2'));
    }

    public function testPsr16StoreLifecycleAndFailClosedExceptions(): void
    {
        $backing = new class () implements CacheInterface {
            /** @var array<string, mixed> */
            public array $data = [];

            public function get(string $key, mixed $default = null): mixed
            {
                return $this->data[$key] ?? $default;
            }

            public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
            {
                $this->data[$key] = $value;

                return true;
            }

            public function delete(string $key): bool
            {
                unset($this->data[$key]);

                return true;
            }

            public function clear(): bool
            {
                $this->data = [];

                return true;
            }

            public function getMultiple(iterable $keys, mixed $default = null): iterable
            {
                $out = [];
                foreach ($keys as $key) {
                    $out[$key] = $this->get($key, $default);
                }

                return $out;
            }

            /** @param iterable<string, mixed> $values */
            public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
            {
                foreach ($values as $k => $v) {
                    $this->set($k, $v, $ttl);
                }

                return true;
            }

            public function deleteMultiple(iterable $keys): bool
            {
                foreach ($keys as $k) {
                    $this->delete($k);
                }

                return true;
            }

            public function has(string $key): bool
            {
                return array_key_exists($key, $this->data);
            }
        };

        $store = new Psr16ReplayStore($backing, 'gk:');

        self::assertFalse($store->has('evt1'));
        self::assertTrue($store->acquireLock('evt1', 30));
        self::assertFalse($store->acquireLock('evt1', 30));

        $store->commit('evt1', 3600);
        self::assertTrue($store->has('evt1'));
        self::assertFalse($store->acquireLock('evt1', 30));

        $store->forget('evt1');
        self::assertFalse($store->has('evt1'));
    }

    public function testPsr16StoreWrapsFailuresInReplayStoreException(): void
    {
        $failing = new class () implements CacheInterface {
            public function get(string $key, mixed $default = null): mixed
            {
                throw new RuntimeException('Redis down');
            }

            public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
            {
                throw new RuntimeException('Redis down');
            }

            public function delete(string $key): bool
            {
                throw new RuntimeException('Redis down');
            }

            public function clear(): bool
            {
                throw new RuntimeException('Redis down');
            }

            public function getMultiple(iterable $keys, mixed $default = null): iterable
            {
                throw new RuntimeException('Redis down');
            }

            /** @param iterable<string, mixed> $values */
            public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
            {
                throw new RuntimeException('Redis down');
            }

            public function deleteMultiple(iterable $keys): bool
            {
                throw new RuntimeException('Redis down');
            }

            public function has(string $key): bool
            {
                throw new RuntimeException('Redis down');
            }
        };

        $store = new Psr16ReplayStore($failing);

        $this->expectException(ReplayStoreException::class);
        $store->has('evt1');
    }

    public function testPsr16StoreFailsClosedWhenSetReturnsFalse(): void
    {
        $falseWriteCache = new class () implements CacheInterface {
            public function get(string $key, mixed $default = null): mixed
            {
                return $default;
            }

            public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
            {
                return false;
            }

            public function delete(string $key): bool
            {
                return true;
            }

            public function clear(): bool
            {
                return true;
            }

            public function getMultiple(iterable $keys, mixed $default = null): iterable
            {
                return [];
            }

            /** @param iterable<string, mixed> $values */
            public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
            {
                return false;
            }

            public function deleteMultiple(iterable $keys): bool
            {
                return true;
            }

            public function has(string $key): bool
            {
                return false;
            }
        };

        $store = new Psr16ReplayStore($falseWriteCache);

        $thrownAcquire = false;
        try {
            $store->acquireLock('evt_false', 30);
        } catch (ReplayStoreException) {
            $thrownAcquire = true;
        }
        self::assertTrue($thrownAcquire);

        $this->expectException(ReplayStoreException::class);
        $store->commit('evt_false', 3600);
    }
}
