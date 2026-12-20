<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Bridge;

use CodeIgniter\Cache\CacheInterface;
use CodeIgniter\HTTP\Header;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Bridge\CodeIgniter4\CodeIgniterCacheReplayStore;
use RizkyMiff\Gatekeeper\Bridge\CodeIgniter4\GatekeeperConfig;
use RizkyMiff\Gatekeeper\Bridge\CodeIgniter4\WebhookGuardFilter;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use RizkyMiff\Gatekeeper\Verifier\HmacVerifier;
use RizkyMiff\Gatekeeper\WebhookGuard;
use RuntimeException;

final class CodeIgniter4BridgeTest extends TestCase
{
    private const SECRET = 'ci4_secret';

    private function makeInMemoryCi4Cache(): CacheInterface
    {
        return new class () implements CacheInterface {
            /** @var array<string, mixed> */
            public array $items = [];

            public function initialize(): void
            {
            }

            public function get(string $key): mixed
            {
                return $this->items[$key] ?? null;
            }

            public function remember(string $key, int $ttl, \Closure $callback): mixed
            {
                if (!array_key_exists($key, $this->items)) {
                    $this->items[$key] = $callback();
                }

                return $this->items[$key];
            }

            public function save(string $key, mixed $value, int $ttl = 60): bool
            {
                $this->items[$key] = $value;

                return true;
            }

            public function delete(string $key): bool
            {
                unset($this->items[$key]);

                return true;
            }

            public function deleteMatching(string $pattern): int
            {
                return 0;
            }

            public function increment(string $key, int $offset = 1): int|bool
            {
                return false;
            }

            public function decrement(string $key, int $offset = 1): int|bool
            {
                return false;
            }

            public function clean(): bool
            {
                $this->items = [];

                return true;
            }

            /** @return array<string, mixed> */
            public function getCacheInfo(): array
            {
                return [];
            }

            /** @return array<string, mixed>|null */
            public function getMetaData(string $key): ?array
            {
                return null;
            }

            public function isSupported(): bool
            {
                return true;
            }
        };
    }

    /**
     * @param array<string, string> $headers
     */
    private function makeCi4Request(string $body, array $headers = []): RequestInterface
    {
        $headerObjects = [];
        foreach ($headers as $name => $value) {
            $headerObjects[$name] = new Header($name, $value);
        }

        $req = $this->createMock(RequestInterface::class);
        $req->method('getBody')->willReturn($body);
        $req->method('headers')->willReturn($headerObjects);
        $req->method('getMethod')->willReturn('POST');
        $uri = $this->createMock(\CodeIgniter\HTTP\URI::class);
        $uri->method('__toString')->willReturn('https://example.test/webhooks/ci4');
        $req->method('getUri')->willReturn($uri);

        return $req;
    }

    private function makeCi4Response(int $status): ResponseInterface
    {
        $res = $this->createMock(ResponseInterface::class);
        $res->method('getStatusCode')->willReturn($status);

        return $res;
    }

    public function testFilterBeforeAfterCommitsOn2xxRejects401And409AndReleasesOn500(): void
    {
        $store = new CodeIgniterCacheReplayStore($this->makeInMemoryCi4Cache());
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);

        $config = new GatekeeperConfig(
            guards: ['default' => static fn (): WebhookGuard => $guard],
            responseFactory: function (int $status, array $payload): ResponseInterface {
                $res = $this->createMock(ResponseInterface::class);
                $res->method('getStatusCode')->willReturn($status);
                $res->method('getBody')->willReturn((string) json_encode($payload));

                return $res;
            },
        );

        $filter = new WebhookGuardFilter($config);
        $body = '{"event":"ci4.paid"}';
        $sig = hash_hmac('sha256', $body, self::SECRET);

        // 1. Valid -> before() returns null, after(200) commits
        $req1 = $this->makeCi4Request($body, ['X-Signature' => $sig, 'Webhook-Id' => 'ci4_1']);
        self::assertNull($filter->before($req1, ['default']));
        $filter->after($req1, $this->makeCi4Response(200), ['default']);

        // 2. Replay -> before() returns 409 response
        $req2 = $this->makeCi4Request($body, ['X-Signature' => $sig, 'Webhook-Id' => 'ci4_1']);
        $replayRes = $filter->before($req2, ['default']);
        self::assertInstanceOf(ResponseInterface::class, $replayRes);
        self::assertSame(409, $replayRes->getStatusCode());

        // 3. Invalid signature -> 401
        $req3 = $this->makeCi4Request($body, ['X-Signature' => 'bad']);
        $badRes = $filter->before($req3, ['default']);
        self::assertInstanceOf(ResponseInterface::class, $badRes);
        self::assertSame(401, $badRes->getStatusCode());

        // 4. 500 releases lock -> retry passes
        $body500 = '{"event":"ci4.500"}';
        $sig500 = hash_hmac('sha256', $body500, self::SECRET);
        $req4 = $this->makeCi4Request($body500, ['X-Signature' => $sig500]);
        self::assertNull($filter->before($req4, ['default']));
        $filter->after($req4, $this->makeCi4Response(500), ['default']);

        $req4Retry = $this->makeCi4Request($body500, ['X-Signature' => $sig500]);
        self::assertNull($filter->before($req4Retry, ['default']));
        $filter->after($req4Retry, $this->makeCi4Response(200), ['default']);
    }

    public function testFilterReleasesLockOnRequestTeardownWhenAfterIsSkipped(): void
    {
        $store = new CodeIgniterCacheReplayStore($this->makeInMemoryCi4Cache());
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $config = new GatekeeperConfig(
            guards: ['default' => static fn (): WebhookGuard => $guard],
        );

        $filter = new WebhookGuardFilter($config);
        $body = '{"event":"ci4.crash"}';
        $sig = hash_hmac('sha256', $body, self::SECRET);

        // Use a plain Request subclass (not a PHPUnit mock, which TestCase retains until tearDown)
        $uri = $this->createMock(\CodeIgniter\HTTP\URI::class);
        $uri->method('__toString')->willReturn('https://example.test/webhooks/ci4');
        $req1 = new class ($uri) extends \CodeIgniter\HTTP\Request {
            public function __construct(private readonly \CodeIgniter\HTTP\URI $stubUri)
            {
            }

            public function getMethod(): string
            {
                return 'POST';
            }

            public function getUri(): \CodeIgniter\HTTP\URI
            {
                return $this->stubUri;
            }
        };
        $req1->setBody($body);
        $req1->setHeader('X-Signature', $sig);

        // Simulate controller exception: before() runs, after() never runs, request is freed
        self::assertNull($filter->before($req1, ['default']));
        unset($req1);

        // Immediate retry must succeed instead of hitting 409 InFlightConflict
        $reqRetry = $this->makeCi4Request($body, ['X-Signature' => $sig]);
        self::assertNull($filter->before($reqRetry, ['default']));
        $filter->after($reqRetry, $this->makeCi4Response(200), ['default']);
    }

    public function testFilterPropagatesReplayStoreExceptionFailClosed(): void
    {
        $failingStore = new class () implements ReplayStoreInterface {
            public function acquireLock(string $key, int $ttlSeconds): bool
            {
                throw new ReplayStoreException('CI4 cache down');
            }

            public function commit(string $key, int $ttlSeconds): void
            {
            }

            public function releaseLock(string $key): void
            {
            }

            public function has(string $key): bool
            {
                throw new ReplayStoreException('CI4 cache down');
            }

            public function forget(string $key): void
            {
            }
        };

        $config = new GatekeeperConfig(
            guards: ['default' => static fn (): WebhookGuard => new WebhookGuard(
                new HmacVerifier(self::SECRET, 'X-Signature'),
                $failingStore,
            )],
        );

        $filter = new WebhookGuardFilter($config);
        $body = '{}';
        $req = $this->makeCi4Request($body, [
            'X-Signature' => hash_hmac('sha256', $body, self::SECRET),
            'Webhook-Id' => 'ci4_fail',
        ]);

        $this->expectException(ReplayStoreException::class);
        $filter->before($req, ['default']);
    }

    public function testCodeIgniterCacheReplayStoreWrapsFailuresInReplayStoreException(): void
    {
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('get')->willThrowException(new RuntimeException('Redis unavailable'));

        $store = new CodeIgniterCacheReplayStore($cache);

        $this->expectException(ReplayStoreException::class);
        $store->has('k1');
    }

    public function testFilterForwardsRequestUriToVerifier(): void
    {
        $capturedUri = '';
        $verifier = new class ($capturedUri) implements \RizkyMiff\Gatekeeper\Verifier\VerifierInterface {
            public function __construct(public string &$uriRef)
            {
            }

            public function verify(\RizkyMiff\Gatekeeper\WebhookRequest $request): \RizkyMiff\Gatekeeper\VerificationResult
            {
                $this->uriRef = $request->uri;

                return \RizkyMiff\Gatekeeper\VerificationResult::passed();
            }
        };

        $config = new GatekeeperConfig(
            guards: ['default' => static fn (): WebhookGuard => new WebhookGuard($verifier)],
        );
        $filter = new WebhookGuardFilter($config);
        $req = $this->makeCi4Request('{}');
        self::assertNull($filter->before($req, ['default']));
        self::assertSame('https://example.test/webhooks/ci4', $capturedUri);
    }
}
