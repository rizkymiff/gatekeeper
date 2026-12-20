<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Clock\FrozenClock;
use RizkyMiff\Gatekeeper\Clock\SystemClock;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\Exception\GatekeeperException;
use RizkyMiff\Gatekeeper\Exception\InFlightConflictException;
use RizkyMiff\Gatekeeper\Exception\ReplayDetectedException;
use RizkyMiff\Gatekeeper\Exception\ReplayStoreException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookRequest;

final class CoreValueObjectsTest extends TestCase
{
    public function testWebhookRequestNormalizesHeadersCaseInsensitivelyAndPreservesRawBody(): void
    {
        $rawBody = "{\"event\":\"payment.paid\",\"amount\":1000}\n  ";
        $request = new WebhookRequest(
            rawBody: $rawBody,
            headers: [
                'X-Signature' => 'abc123',
                'X-Multi' => ['first', 'second'],
                'Content-Type' => 'application/json',
            ],
            method: 'POST',
            uri: '/webhooks/payments',
        );

        self::assertSame($rawBody, $request->rawBody);
        self::assertSame('POST', $request->method);
        self::assertSame('/webhooks/payments', $request->uri);
        self::assertSame('abc123', $request->header('x-signature'));
        self::assertSame('abc123', $request->header('X-SIGNATURE'));
        self::assertSame('first', $request->header('x-multi'));
        self::assertSame(['first', 'second'], $request->headerValues('X-MULTI'));
        self::assertNull($request->header('x-missing'));
        self::assertSame([], $request->headerValues('x-missing'));
    }

    public function testVerificationResultFactoriesAndWithReplayKey(): void
    {
        $passed = VerificationResult::passed(
            timestamp: 1700000000,
            signature: 'sig123',
            metadata: ['algo' => 'sha256'],
        );

        self::assertTrue($passed->valid);
        self::assertNull($passed->reason);
        self::assertSame(1700000000, $passed->timestamp);
        self::assertSame('sig123', $passed->signature);
        self::assertNull($passed->replayKey);
        self::assertSame(['algo' => 'sha256'], $passed->metadata);

        $withKey = $passed->withReplayKey('id:abc');
        self::assertNull($passed->replayKey);
        self::assertSame('id:abc', $withKey->replayKey);
        self::assertSame('sig123', $withKey->signature);

        $failed = VerificationResult::failed(
            reason: FailureReason::InvalidSignature,
            message: 'Signature mismatch',
            timestamp: 1700000000,
        );

        self::assertFalse($failed->valid);
        self::assertSame(FailureReason::InvalidSignature, $failed->reason);
        self::assertSame('Signature mismatch', $failed->message);
        self::assertSame(1700000000, $failed->timestamp);
    }

    public function testExceptionHierarchyAndResultAttachment(): void
    {
        $result = VerificationResult::failed(FailureReason::ReplayDetected, 'Duplicate webhook');
        $replay = new ReplayDetectedException($result);
        $inFlight = new InFlightConflictException(
            VerificationResult::failed(FailureReason::InFlightConflict, 'Already processing'),
        );
        $storeErr = new ReplayStoreException('Redis unreachable');
        $configErr = new ConfigurationException('Invalid secret');

        self::assertInstanceOf(VerificationFailedException::class, $replay);
        self::assertInstanceOf(GatekeeperException::class, $replay);
        self::assertSame($result, $replay->result);
        self::assertSame('Duplicate webhook', $replay->getMessage());

        self::assertInstanceOf(VerificationFailedException::class, $inFlight);
        self::assertInstanceOf(GatekeeperException::class, $storeErr);
        self::assertInstanceOf(GatekeeperException::class, $configErr);
    }

    public function testFrozenClockAdvancesDeterministically(): void
    {
        $start = new DateTimeImmutable('@1700000000');
        $clock = new FrozenClock($start);

        self::assertSame(1700000000, $clock->now()->getTimestamp());

        $clock->advance(120);
        self::assertSame(1700000120, $clock->now()->getTimestamp());

        $systemClock = new SystemClock();
        self::assertGreaterThan(1700000000, $systemClock->now()->getTimestamp());
    }

    public function testWebhookRequestFromGlobalsReadsServerFallbackHeadersMethodAndUri(): void
    {
        $backup = $_SERVER;
        $_SERVER = [
            'HTTP_X_SIGNATURE' => 'sig_from_server',
            'CONTENT_TYPE' => 'application/json',
            'CONTENT_LENGTH' => '12',
            'REQUEST_METHOD' => 'PUT',
            'REQUEST_URI' => '/webhooks/test',
        ];

        try {
            $req = WebhookRequest::fromGlobals();
            self::assertSame('sig_from_server', $req->header('X-Signature'));
            self::assertSame('application/json', $req->header('Content-Type'));
            self::assertSame('12', $req->header('Content-Length'));
            self::assertSame('PUT', $req->method);
            self::assertSame('/webhooks/test', $req->uri);
        } finally {
            $_SERVER = $backup;
        }
    }
}
