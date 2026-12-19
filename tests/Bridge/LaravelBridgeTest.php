<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Bridge;

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Bridge\Laravel\GuardManager;
use RizkyMiff\Gatekeeper\Bridge\Laravel\LaravelCacheReplayStore;
use RizkyMiff\Gatekeeper\Bridge\Laravel\WebhookGuardMiddleware;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use RizkyMiff\Gatekeeper\Verifier\HmacVerifier;
use RizkyMiff\Gatekeeper\WebhookGuard;
use RuntimeException;

final class LaravelBridgeTest extends TestCase
{
    private const SECRET = 'laravel_octane_secret';

    /**
     * @param array<string, string> $headers
     */
    private function makeLaravelRequest(string $body, array $headers = []): Request
    {
        $server = [];
        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }

        return Request::create('/webhooks/inbound', 'POST', [], [], [], $server, $body);
    }

    private function makeCacheFactory(?CacheRepository $repo = null): CacheFactory
    {
        $repository = $repo ?? new Repository(new ArrayStore());

        return new class ($repository) implements CacheFactory {
            public int $storeCalls = 0;

            public function __construct(private readonly CacheRepository $repo)
            {
            }

            public function store($name = null): CacheRepository
            {
                $this->storeCalls++;

                return $this->repo;
            }
        };
    }

    public function testMiddlewarePassesValidRequestCommitsOn2xxAndBlocksReplayWith409(): void
    {
        $factory = $this->makeCacheFactory();
        $manager = new GuardManager([
            'guards' => [
                'default' => [
                    'driver' => 'hmac',
                    'secrets' => self::SECRET,
                    'signature_header' => 'X-Signature',
                    'replay_cache' => ['enabled' => true, 'store' => 'array'],
                ],
            ],
        ], $factory);

        $middleware = new WebhookGuardMiddleware($manager);
        $body = '{"event":"paid"}';
        $sig = hash_hmac('sha256', $body, self::SECRET);
        $req = $this->makeLaravelRequest($body, ['X-Signature' => $sig, 'Webhook-Id' => 'wh_lar_1']);

        $res1 = $middleware->handle($req, static fn (): Response => new Response('ok', 200));
        self::assertSame(200, $res1->getStatusCode());

        // Replay -> 409 Conflict
        $res2 = $middleware->handle($req, static fn (): Response => new Response('ok', 200));
        self::assertSame(409, $res2->getStatusCode());

        // Invalid signature -> 401 Unauthorized
        $badReq = $this->makeLaravelRequest($body, ['X-Signature' => 'invalid']);
        $res3 = $middleware->handle($badReq, static fn (): Response => new Response('ok', 200));
        self::assertSame(401, $res3->getStatusCode());
    }

    public function testMiddlewareReleasesLockOn500ResponseAndException(): void
    {
        $factory = $this->makeCacheFactory();
        $manager = new GuardManager([
            'guards' => [
                'default' => [
                    'driver' => 'hmac',
                    'secrets' => self::SECRET,
                    'signature_header' => 'X-Signature',
                    'replay_cache' => ['enabled' => true],
                ],
            ],
        ], $factory);

        $middleware = new WebhookGuardMiddleware($manager);
        $body = '{"event":"retry_me"}';
        $sig = hash_hmac('sha256', $body, self::SECRET);
        $req = $this->makeLaravelRequest($body, ['X-Signature' => $sig, 'Webhook-Id' => 'wh_lar_500']);

        $res500 = $middleware->handle($req, static fn (): Response => new Response('err', 500));
        self::assertSame(500, $res500->getStatusCode());

        // Retry after 500 succeeds
        $res200 = $middleware->handle($req, static fn (): Response => new Response('ok', 200));
        self::assertSame(200, $res200->getStatusCode());

        // Exception thrown by controller releases lock so retry succeeds
        $reqExc = $this->makeLaravelRequest($body, ['X-Signature' => $sig, 'Webhook-Id' => 'wh_lar_exc']);
        try {
            $middleware->handle($reqExc, static function (): Response {
                throw new RuntimeException('Controller boom');
            });
        } catch (RuntimeException) {
            // Expected
        }
        self::assertSame(200, $middleware->handle($reqExc, static fn (): Response => new Response('ok', 200))->getStatusCode());
    }

    public function testMiddlewareDoesNotSwallowDownstreamVerificationFailedException(): void
    {
        $manager = new GuardManager([
            'guards' => [
                'default' => [
                    'driver' => 'hmac',
                    'secrets' => self::SECRET,
                    'signature_header' => 'X-Signature',
                    'replay_cache' => ['enabled' => false],
                ],
            ],
        ]);

        $middleware = new WebhookGuardMiddleware($manager);
        $body = '{}';
        $req = $this->makeLaravelRequest($body, ['X-Signature' => hash_hmac('sha256', $body, self::SECRET)]);

        $this->expectException(VerificationFailedException::class);
        $this->expectExceptionMessage('Downstream error');
        $middleware->handle($req, static function (): Response {
            throw new VerificationFailedException(\RizkyMiff\Gatekeeper\VerificationResult::failed(
                \RizkyMiff\Gatekeeper\FailureReason::InvalidSignature,
                'Downstream error',
            ));
        });
    }

    public function testMiddlewarePropagatesReplayStoreExceptionFailClosed(): void
    {
        $failingStore = new class () implements ReplayStoreInterface {
            public function acquireLock(string $key, int $ttlSeconds): bool
            {
                throw new ReplayStoreException('Redis down');
            }

            public function commit(string $key, int $ttlSeconds): void
            {
            }

            public function releaseLock(string $key): void
            {
            }

            public function has(string $key): bool
            {
                throw new ReplayStoreException('Redis down');
            }

            public function forget(string $key): void
            {
            }
        };

        $manager = new GuardManager([]);
        $manager->extend('payments', static fn (): WebhookGuard => new WebhookGuard(
            new HmacVerifier(self::SECRET, 'X-Signature'),
            $failingStore,
        ));

        $middleware = new WebhookGuardMiddleware($manager);
        $body = '{}';
        $req = $this->makeLaravelRequest($body, [
            'X-Signature' => hash_hmac('sha256', $body, self::SECRET),
            'Webhook-Id' => 'wh_down',
        ]);

        $this->expectException(ReplayStoreException::class);
        $middleware->handle($req, static fn (): Response => new Response('ok', 200), 'payments');
    }

    public function testMiddlewareSupportsCustomFailureResponder(): void
    {
        $manager = new GuardManager([
            'guards' => [
                'default' => [
                    'driver' => 'hmac',
                    'secrets' => self::SECRET,
                    'signature_header' => 'X-Signature',
                    'replay_cache' => ['enabled' => true],
                ],
            ],
        ], $this->makeCacheFactory());

        $middleware = new WebhookGuardMiddleware(
            $manager,
            failureResponder: static fn (VerificationFailedException $e): JsonResponse => new JsonResponse(['custom' => $e->result->reason?->value], 200),
        );

        $body = '{"x":1}';
        $req = $this->makeLaravelRequest($body, [
            'X-Signature' => hash_hmac('sha256', $body, self::SECRET),
            'Webhook-Id' => 'wh_custom',
        ]);

        self::assertSame(200, $middleware->handle($req, static fn (): Response => new Response('ok', 200))->getStatusCode());
        $dup = $middleware->handle($req, static fn (): Response => new Response('ok', 200));
        self::assertSame(200, $dup->getStatusCode());
        self::assertStringContainsString('replay_detected', (string) $dup->getContent());
    }

    public function testOctaneMultiRequestIsolationWithSharedMiddlewareAndManager(): void
    {
        $repo = new Repository(new ArrayStore());
        $factory = new class ($repo) implements CacheFactory {
            public int $storeCalls = 0;

            public function __construct(private readonly CacheRepository $repo)
            {
            }

            public function store($name = null): CacheRepository
            {
                $this->storeCalls++;

                return $this->repo;
            }
        };

        $manager = new GuardManager([
            'guards' => [
                'alpha' => [
                    'driver' => 'hmac',
                    'secrets' => 'secret_alpha',
                    'signature_header' => 'X-Alpha-Sig',
                    'replay_cache' => ['enabled' => true],
                ],
                'beta' => [
                    'driver' => 'static_token',
                    'tokens' => 'tok_beta',
                    'header' => 'X-Beta-Token',
                    'replay_cache' => ['enabled' => false],
                ],
            ],
        ], $factory);

        // Single middleware instance reused across multiple Octane requests
        $middleware = new WebhookGuardMiddleware($manager);

        $r1 = $this->makeLaravelRequest('{"n":1}', [
            'X-Alpha-Sig' => hash_hmac('sha256', '{"n":1}', 'secret_alpha'),
            'Webhook-Id' => 'oct_1',
        ]);
        self::assertSame(200, $middleware->handle($r1, static fn (): Response => new Response('ok', 200), 'alpha')->getStatusCode());

        $r2 = $this->makeLaravelRequest('{"n":2}', ['X-Beta-Token' => 'tok_beta']);
        self::assertSame(200, $middleware->handle($r2, static fn (): Response => new Response('ok', 200), 'beta')->getStatusCode());

        $r3 = $this->makeLaravelRequest('{"n":3}', ['X-Alpha-Sig' => 'wrong']);
        self::assertSame(401, $middleware->handle($r3, static fn (): Response => new Response('ok', 200), 'alpha')->getStatusCode());

        // r1 replay still rejected, r4 new id still passes
        self::assertSame(409, $middleware->handle($r1, static fn (): Response => new Response('ok', 200), 'alpha')->getStatusCode());

        $r4 = $this->makeLaravelRequest('{"n":1}', [
            'X-Alpha-Sig' => hash_hmac('sha256', '{"n":1}', 'secret_alpha'),
            'Webhook-Id' => 'oct_2',
        ]);
        self::assertSame(200, $middleware->handle($r4, static fn (): Response => new Response('ok', 200), 'alpha')->getStatusCode());

        // Verify lazy resolution via CacheFactory across requests (Octane-safe)
        self::assertGreaterThan(2, $factory->storeCalls);
    }

    public function testLaravelCacheReplayStoreWrapsFailuresInReplayStoreException(): void
    {
        $failingFactory = new class () implements CacheFactory {
            public function store($name = null): CacheRepository
            {
                throw new RuntimeException('Cache connection refused');
            }
        };

        $store = new LaravelCacheReplayStore($failingFactory);

        $this->expectException(ReplayStoreException::class);
        $store->has('k1');
    }
}
