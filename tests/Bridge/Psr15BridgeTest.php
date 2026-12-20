<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Bridge;

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RizkyMiff\Gatekeeper\Bridge\Psr15\WebhookGuardMiddleware;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Replay\InMemoryReplayStore;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use RizkyMiff\Gatekeeper\Verifier\HmacVerifier;
use RizkyMiff\Gatekeeper\WebhookGuard;

final class Psr15BridgeTest extends TestCase
{
    private const SECRET = 'psr15_secret';

    public function testPsr15MiddlewarePassesRewindsBodyCommitsReleasesAndMapsStatusCodes(): void
    {
        $factory = new Psr17Factory();
        $store = new InMemoryReplayStore();
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $middleware = new WebhookGuardMiddleware($guard, $factory);

        $body = '{"event":"psr15.ok"}';
        $sig = hash_hmac('sha256', $body, self::SECRET);
        $req = (new ServerRequest('POST', '/webhook', ['X-Signature' => $sig, 'Webhook-Id' => 'psr_1'], $body));

        $capturedBody = '';
        $okHandler = new class ($factory, $capturedBody) implements RequestHandlerInterface {
            public function __construct(
                private readonly Psr17Factory $factory,
                public string &$ref,
            ) {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->ref = (string) $request->getBody();

                return $this->factory->createResponse(200);
            }
        };

        $res1 = $middleware->process($req, $okHandler);
        self::assertSame(200, $res1->getStatusCode());
        self::assertSame($body, $capturedBody);

        // Replay -> 409
        $res2 = $middleware->process($req, $okHandler);
        self::assertSame(409, $res2->getStatusCode());

        // Invalid signature -> 401
        $badReq = new ServerRequest('POST', '/webhook', ['X-Signature' => 'bad'], $body);
        $res3 = $middleware->process($badReq, $okHandler);
        self::assertSame(401, $res3->getStatusCode());

        // 500 releases lock so retry passes
        $body500 = '{"event":"psr15.500"}';
        $sig500 = hash_hmac('sha256', $body500, self::SECRET);
        $req500 = new ServerRequest('POST', '/webhook', ['X-Signature' => $sig500], $body500);
        $errHandler = new class ($factory) implements RequestHandlerInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(500);
            }
        };

        self::assertSame(500, $middleware->process($req500, $errHandler)->getStatusCode());
        self::assertSame(200, $middleware->process($req500, $okHandler)->getStatusCode());
    }

    public function testPsr15MiddlewarePropagatesReplayStoreExceptionFailClosed(): void
    {
        $factory = new Psr17Factory();
        $failingStore = new class () implements ReplayStoreInterface {
            public function acquireLock(string $key, int $ttlSeconds): bool
            {
                throw new ReplayStoreException('down');
            }

            public function commit(string $key, int $ttlSeconds): void
            {
            }

            public function releaseLock(string $key): void
            {
            }

            public function has(string $key): bool
            {
                throw new ReplayStoreException('down');
            }

            public function forget(string $key): void
            {
            }
        };

        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $failingStore);
        $middleware = new WebhookGuardMiddleware($guard, $factory);
        $body = '{}';
        $req = new ServerRequest('POST', '/webhook', [
            'X-Signature' => hash_hmac('sha256', $body, self::SECRET),
            'Webhook-Id' => 'psr_fail',
        ], $body);

        $handler = new class ($factory) implements RequestHandlerInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(200);
            }
        };

        $this->expectException(ReplayStoreException::class);
        $middleware->process($req, $handler);
    }

    public function testPsr15MiddlewareDoesNotSwallowDownstreamVerificationFailedException(): void
    {
        $factory = new Psr17Factory();
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'));
        $middleware = new WebhookGuardMiddleware($guard, $factory);
        $body = '{}';
        $req = new ServerRequest('POST', '/webhook', [
            'X-Signature' => hash_hmac('sha256', $body, self::SECRET),
        ], $body);

        $throwingHandler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                throw new \RizkyMiff\Gatekeeper\Exception\VerificationFailedException(
                    \RizkyMiff\Gatekeeper\VerificationResult::failed(
                        \RizkyMiff\Gatekeeper\FailureReason::InvalidSignature,
                        'Inner failure',
                    ),
                );
            }
        };

        $this->expectException(\RizkyMiff\Gatekeeper\Exception\VerificationFailedException::class);
        $this->expectExceptionMessage('Inner failure');
        $middleware->process($req, $throwingHandler);
    }
}
