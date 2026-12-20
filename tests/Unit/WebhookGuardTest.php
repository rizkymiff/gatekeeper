<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Clock\FrozenClock;
use RizkyMiff\Gatekeeper\Exception\InFlightConflictException;
use RizkyMiff\Gatekeeper\Exception\ReplayDetectedException;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\Replay\InMemoryReplayStore;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\Verifier\HmacVerifier;
use RizkyMiff\Gatekeeper\WebhookGuard;
use RizkyMiff\Gatekeeper\WebhookRequest;
use RuntimeException;

final class WebhookGuardTest extends TestCase
{
    private const SECRET = 'gatekeeper_test_secret';

    private function signedRequest(string $body, ?string $deliveryId = null, ?string $timestamp = null): WebhookRequest
    {
        $headers = [];
        $payload = $body;

        if ($timestamp !== null) {
            $headers['X-Timestamp'] = $timestamp;
            $payload = "{$timestamp}.{$body}";
        }

        $headers['X-Signature'] = hash_hmac('sha256', $payload, self::SECRET);

        if ($deliveryId !== null) {
            $headers['Webhook-Id'] = $deliveryId;
        }

        return new WebhookRequest($body, $headers);
    }

    /**
     * @return \Closure(): int
     */
    private function statusHandler(int $status): \Closure
    {
        return static fn (): int => $status;
    }

    public function testStatelessGuardPassesValidWebhookWithoutReplayStore(): void
    {
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'));
        $req = $this->signedRequest('{"ok":true}');

        $out = $guard->guard($req, static fn (WebhookRequest $r, VerificationResult $res): string => $res->valid ? 'handled' : 'no');
        self::assertSame('handled', $out);
    }

    public function testGuardThrowsVerificationFailedExceptionOnInvalidSignature(): void
    {
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'));

        $this->expectException(VerificationFailedException::class);
        $guard->guard(new WebhookRequest('{}', ['X-Signature' => 'bad']), static fn (): string => 'never');
    }

    public function testMarkOnSuccessCommitsOnSuccessAndRejectsReplay(): void
    {
        $store = new InMemoryReplayStore();
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $req = $this->signedRequest('{"id":1}', deliveryId: 'evt_100');

        $out = $guard->guard($req, $this->statusHandler(200), static fn (int $r): bool => $r === 200);
        self::assertSame(200, $out);

        $this->expectException(ReplayDetectedException::class);
        $guard->guard($req, $this->statusHandler(200), static fn (int $r): bool => $r === 200);
    }

    public function testMarkOnSuccessReleasesLockWhenShouldCommitReturnsFalse(): void
    {
        $store = new InMemoryReplayStore();
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $req = $this->signedRequest('{"id":2}', deliveryId: 'evt_500');

        // First attempt returns 500 -> lock released, NOT committed
        $first = $guard->guard($req, $this->statusHandler(500), static fn (int $r): bool => $r === 200);
        self::assertSame(500, $first);

        // Provider retries -> succeeds and commits
        $retry = $guard->guard($req, $this->statusHandler(200), static fn (int $r): bool => $r === 200);
        self::assertSame(200, $retry);

        // Third attempt -> blocked as replay
        $this->expectException(ReplayDetectedException::class);
        $guard->guard($req, $this->statusHandler(200), static fn (int $r): bool => $r === 200);
    }

    public function testReleasesLockAndRethrowsOriginalExceptionEvenWhenReleaseLockFails(): void
    {
        $store = new class () implements ReplayStoreInterface {
            public bool $releaseCalled = false;

            public function acquireLock(string $key, int $ttlSeconds): bool
            {
                return true;
            }

            public function commit(string $key, int $ttlSeconds): void
            {
            }

            public function releaseLock(string $key): void
            {
                $this->releaseCalled = true;
                throw new ReplayStoreException('Redis dropped during release');
            }

            public function has(string $key): bool
            {
                return false;
            }

            public function forget(string $key): void
            {
            }
        };

        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $req = $this->signedRequest('{"id":3}', deliveryId: 'evt_boom');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Database deadlock');

        try {
            $guard->guard($req, static function (): string {
                throw new RuntimeException('Database deadlock');
            });
        } finally {
            self::assertTrue($store->releaseCalled);
        }
    }

    public function testThrowsInFlightConflictExceptionWhenLockAlreadyHeld(): void
    {
        $store = new InMemoryReplayStore();
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $req = $this->signedRequest('{"id":4}', deliveryId: 'evt_concurrent');

        $guard->begin($req);

        $this->expectException(InFlightConflictException::class);
        $guard->guard($req, static fn (): string => 'never');
    }

    public function testFailClosedThrowsReplayStoreExceptionWhenStoreFails(): void
    {
        $failingStore = new class () implements ReplayStoreInterface {
            public function acquireLock(string $key, int $ttlSeconds): bool
            {
                throw new ReplayStoreException('Redis timeout');
            }

            public function commit(string $key, int $ttlSeconds): void
            {
                throw new ReplayStoreException('Redis timeout');
            }

            public function releaseLock(string $key): void
            {
            }

            public function has(string $key): bool
            {
                throw new ReplayStoreException('Redis timeout');
            }

            public function forget(string $key): void
            {
            }
        };

        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $failingStore);
        $req = $this->signedRequest('{"id":5}', deliveryId: 'evt_down');

        $this->expectException(ReplayStoreException::class);
        $guard->guard($req, static fn (): string => 'never');
    }

    public function testFailoverManualResendWithSameBodySucceedsWithNewIdOrTimestampAndAfterForget(): void
    {
        $clock = new FrozenClock(new DateTimeImmutable('@1700000000'));
        $store = new InMemoryReplayStore($clock);
        $verifier = new HmacVerifier(
            secrets: self::SECRET,
            signatureHeader: 'X-Signature',
            timestampHeader: 'X-Timestamp',
            clock: $clock,
        );
        $guard = new WebhookGuard($verifier, $store);

        $sameBody = '{"order_id":"INV-999","status":"PAID"}';

        // 1. Original delivery succeeds
        $req1 = $this->signedRequest($sameBody, deliveryId: 'deliv_1', timestamp: '1700000000');
        self::assertSame('ok', $guard->guard($req1, static fn (): string => 'ok'));

        // 2. Failover manual resend: identical body, fresh delivery ID & timestamp -> MUST SUCCEED
        $req2 = $this->signedRequest($sameBody, deliveryId: 'deliv_2', timestamp: '1700000060');
        self::assertSame('ok', $guard->guard($req2, static fn (): string => 'ok'));

        // 3. Failover resend with exact same timestamp & signature -> blocked until forget()
        $verifyRes = $guard->verify($req1);
        self::assertFalse($verifyRes->valid);
        self::assertSame(FailureReason::ReplayDetected, $verifyRes->reason);

        $sig1 = $req1->header('X-Signature');
        self::assertNotNull($sig1);
        $replayKey = 'sig:' . hash('sha256', '1700000000:' . $sig1);
        $store->forget($replayKey);
        self::assertSame('ok', $guard->guard($req1, static fn (): string => 'ok'));
    }

    public function testTwoPhaseBeginCommitReleaseAndPureVerify(): void
    {
        $store = new InMemoryReplayStore();
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $req = $this->signedRequest('{"step":1}', deliveryId: 'evt_2phase');

        // Pure verify does not mutate store
        $pure = $guard->verify($req);
        self::assertTrue($pure->valid);
        self::assertNotNull($pure->replayKey);
        self::assertFalse($store->has($pure->replayKey));

        // Begin -> release -> begin again -> commit -> replay blocked
        $res1 = $guard->begin($req);
        $guard->release($res1);

        $res2 = $guard->begin($req);
        $guard->commit($res2);

        $this->expectException(ReplayDetectedException::class);
        $guard->begin($req);
    }

    public function testReleasesLockWhenShouldCommitCallbackThrows(): void
    {
        $store = new InMemoryReplayStore();
        $guard = new WebhookGuard(new HmacVerifier(self::SECRET, 'X-Signature'), $store);
        $req = $this->signedRequest('{"step":2}', deliveryId: 'evt_should_commit_throws');

        try {
            $guard->guard(
                $req,
                static fn (): string => 'ok',
                static function (): bool {
                    throw new RuntimeException('shouldCommit failed');
                },
            );
        } catch (RuntimeException) {
            // Expected
        }

        // Lock must have been released so retry succeeds
        self::assertSame('ok', $guard->guard($req, static fn (): string => 'ok'));
    }
}
