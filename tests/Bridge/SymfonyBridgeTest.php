<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Bridge;

use PHPUnit\Framework\TestCase;
use Psr\Cache\CacheItemPoolInterface;
use RizkyMiff\Gatekeeper\Bridge\Symfony\Attribute\VerifyWebhook;
use RizkyMiff\Gatekeeper\Bridge\Symfony\GuardRegistry;
use RizkyMiff\Gatekeeper\Bridge\Symfony\SymfonyCacheReplayStore;
use RizkyMiff\Gatekeeper\Bridge\Symfony\WebhookGuardSubscriber;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use RizkyMiff\Gatekeeper\Verifier\HmacVerifier;
use RizkyMiff\Gatekeeper\WebhookGuard;
use RuntimeException;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;

final class SymfonyBridgeTest extends TestCase
{
    private const SECRET = 'symfony_secret';

    private function dummyKernel(): HttpKernelInterface
    {
        return new class () implements HttpKernelInterface {
            public function handle(Request $request, int $type = self::MAIN_REQUEST, bool $catch = true): Response
            {
                return new Response('ok');
            }
        };
    }

    /**
     * @param array<string, string> $headers
     */
    private function makeRequest(string $body, array $headers = []): Request
    {
        $server = [];
        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }

        return Request::create('/webhooks/sf', 'POST', [], [], [], $server, $body);
    }

    public function testSubscriberVerifiesAttributeCommitsOn2xxRejects401And409AndReleasesOn500OrException(): void
    {
        $store = new SymfonyCacheReplayStore(new ArrayAdapter(), new LockFactory(new InMemoryStore()));
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $subscriber = new WebhookGuardSubscriber(new GuardRegistry(['default' => $guard]));
        $kernel = $this->dummyKernel();

        $controller = new class () {
            #[VerifyWebhook('default')]
            public function handle(): Response
            {
                return new Response('ok', 200);
            }
        };

        $body = '{"event":"sf.paid"}';
        $sig = hash_hmac('sha256', $body, self::SECRET);

        // 1. Valid request -> 200 commits
        $req1 = $this->makeRequest($body, ['X-Signature' => $sig, 'Webhook-Id' => 'sf_1']);
        $ctrlEvent1 = new ControllerEvent($kernel, [$controller, 'handle'], $req1, HttpKernelInterface::MAIN_REQUEST);
        $subscriber->onController($ctrlEvent1);
        $res1 = ($ctrlEvent1->getController())();
        self::assertInstanceOf(Response::class, $res1);
        self::assertSame(200, $res1->getStatusCode());
        $subscriber->onResponse(new ResponseEvent($kernel, $req1, HttpKernelInterface::MAIN_REQUEST, $res1));

        // 2. Replay -> short-circuits controller with 409
        $req2 = $this->makeRequest($body, ['X-Signature' => $sig, 'Webhook-Id' => 'sf_1']);
        $ctrlEvent2 = new ControllerEvent($kernel, [$controller, 'handle'], $req2, HttpKernelInterface::MAIN_REQUEST);
        $subscriber->onController($ctrlEvent2);
        $res2 = ($ctrlEvent2->getController())();
        self::assertInstanceOf(Response::class, $res2);
        self::assertSame(409, $res2->getStatusCode());

        // 3. Invalid sig -> 401
        $req3 = $this->makeRequest($body, ['X-Signature' => 'bad']);
        $ctrlEvent3 = new ControllerEvent($kernel, [$controller, 'handle'], $req3, HttpKernelInterface::MAIN_REQUEST);
        $subscriber->onController($ctrlEvent3);
        $res3 = ($ctrlEvent3->getController())();
        self::assertInstanceOf(Response::class, $res3);
        self::assertSame(401, $res3->getStatusCode());

        // 4. 500 response releases lock -> retry succeeds
        $body500 = '{"event":"sf.500"}';
        $sig500 = hash_hmac('sha256', $body500, self::SECRET);
        $req4 = $this->makeRequest($body500, ['X-Signature' => $sig500]);
        $ctrlEvent4 = new ControllerEvent($kernel, [$controller, 'handle'], $req4, HttpKernelInterface::MAIN_REQUEST);
        $subscriber->onController($ctrlEvent4);
        $subscriber->onResponse(new ResponseEvent($kernel, $req4, HttpKernelInterface::MAIN_REQUEST, new Response('err', 500)));

        $req4Retry = $this->makeRequest($body500, ['X-Signature' => $sig500]);
        $ctrlEvent4Retry = new ControllerEvent($kernel, [$controller, 'handle'], $req4Retry, HttpKernelInterface::MAIN_REQUEST);
        $subscriber->onController($ctrlEvent4Retry);
        $res4Retry = ($ctrlEvent4Retry->getController())();
        self::assertInstanceOf(Response::class, $res4Retry);
        self::assertSame(200, $res4Retry->getStatusCode());

        // 5. Exception releases lock -> retry succeeds
        $bodyExc = '{"event":"sf.exc"}';
        $sigExc = hash_hmac('sha256', $bodyExc, self::SECRET);
        $req5 = $this->makeRequest($bodyExc, ['X-Signature' => $sigExc]);
        $ctrlEvent5 = new ControllerEvent($kernel, [$controller, 'handle'], $req5, HttpKernelInterface::MAIN_REQUEST);
        $subscriber->onController($ctrlEvent5);
        $subscriber->onException(new ExceptionEvent($kernel, $req5, HttpKernelInterface::MAIN_REQUEST, new RuntimeException('boom')));

        $req5Retry = $this->makeRequest($bodyExc, ['X-Signature' => $sigExc]);
        $ctrlEvent5Retry = new ControllerEvent($kernel, [$controller, 'handle'], $req5Retry, HttpKernelInterface::MAIN_REQUEST);
        $subscriber->onController($ctrlEvent5Retry);
        $res5Retry = ($ctrlEvent5Retry->getController())();
        self::assertInstanceOf(Response::class, $res5Retry);
        self::assertSame(200, $res5Retry->getStatusCode());
    }

    public function testSubscriberPropagatesReplayStoreExceptionFailClosed(): void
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

        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $failingStore);
        $subscriber = new WebhookGuardSubscriber(new GuardRegistry(['default' => $guard]));
        $kernel = $this->dummyKernel();

        $controller = new class () {
            #[VerifyWebhook('default')]
            public function handle(): Response
            {
                return new Response('ok');
            }
        };

        $body = '{}';
        $req = $this->makeRequest($body, [
            'X-Signature' => hash_hmac('sha256', $body, self::SECRET),
            'Webhook-Id' => 'sf_fail',
        ]);

        $this->expectException(ReplayStoreException::class);
        $subscriber->onController(new ControllerEvent($kernel, [$controller, 'handle'], $req, HttpKernelInterface::MAIN_REQUEST));
    }

    public function testSymfonyCacheReplayStoreWrapsPoolFailuresInReplayStoreException(): void
    {
        $pool = $this->createMock(CacheItemPoolInterface::class);
        $pool->method('hasItem')->willThrowException(new RuntimeException('Pool down'));

        $store = new SymfonyCacheReplayStore($pool);

        $this->expectException(ReplayStoreException::class);
        $store->has('k1');
    }

    public function testSubscriberRegistersHighPriorityForExceptionEvent(): void
    {
        $events = WebhookGuardSubscriber::getSubscribedEvents();
        self::assertGreaterThanOrEqual(255, $events[\Symfony\Component\HttpKernel\KernelEvents::EXCEPTION][1]);
    }

    public function testSubscriberIgnoresSubRequests(): void
    {
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'));
        $subscriber = new WebhookGuardSubscriber(new GuardRegistry(['default' => $guard]));
        $kernel = $this->dummyKernel();

        $controller = new class () {
            #[VerifyWebhook('default')]
            public function handle(): Response
            {
                return new Response('sub-ok', 200);
            }
        };

        $req = $this->makeRequest('{}', ['X-Signature' => 'invalid']);
        $subEvent = new ControllerEvent($kernel, [$controller, 'handle'], $req, HttpKernelInterface::SUB_REQUEST);
        $subscriber->onController($subEvent);

        $res = ($subEvent->getController())();
        self::assertInstanceOf(Response::class, $res);
        self::assertSame(200, $res->getStatusCode());
        self::assertSame('sub-ok', $res->getContent());
    }
}
