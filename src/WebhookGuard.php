<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper;

use Closure;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\Exception\InFlightConflictException;
use RizkyMiff\Gatekeeper\Exception\ReplayDetectedException;
use RizkyMiff\Gatekeeper\Exception\VerificationFailedException;
use RizkyMiff\Gatekeeper\Replay\DefaultReplayKeyResolver;
use RizkyMiff\Gatekeeper\Replay\ReplayKeyResolverInterface;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use RizkyMiff\Gatekeeper\Verifier\VerifierInterface;
use Throwable;

final readonly class WebhookGuard
{
    private ReplayKeyResolverInterface $keyResolver;

    public function __construct(
        private VerifierInterface $verifier,
        private ?ReplayStoreInterface $replayStore = null,
        ?ReplayKeyResolverInterface $keyResolver = null,
        private int $replayTtlSeconds = 86400,
        private int $lockTtlSeconds = 30,
    ) {
        if ($this->replayTtlSeconds <= 0) {
            throw new ConfigurationException('Replay TTL seconds must be > 0.');
        }

        if ($this->lockTtlSeconds <= 0) {
            throw new ConfigurationException('In-flight lock TTL seconds must be > 0.');
        }

        $this->keyResolver = $keyResolver ?? new DefaultReplayKeyResolver();
    }

    public function replayStore(): ?ReplayStoreInterface
    {
        return $this->replayStore;
    }

    /**
     * Pure verification check (does not mutate replay store).
     */
    public function verify(WebhookRequest $request): VerificationResult
    {
        $result = $this->verifier->verify($request);
        if (!$result->valid) {
            return $result;
        }

        if ($this->replayStore === null) {
            return $result;
        }

        $replayKey = $this->keyResolver->resolve($request, $result);
        if ($replayKey === null) {
            return $result;
        }

        if ($this->replayStore->has($replayKey)) {
            return VerificationResult::failed(
                reason: FailureReason::ReplayDetected,
                message: 'Webhook replay detected.',
                timestamp: $result->timestamp,
                metadata: $result->metadata,
            );
        }

        return $result->withReplayKey($replayKey);
    }

    /**
     * Two-phase step 1: verifies signature and acquires in-flight lock.
     *
     * @throws VerificationFailedException
     */
    public function begin(WebhookRequest $request): VerificationResult
    {
        $result = $this->verifier->verify($request);
        if (!$result->valid) {
            throw new VerificationFailedException($result);
        }

        if ($this->replayStore === null) {
            return $result;
        }

        $replayKey = $this->keyResolver->resolve($request, $result);
        if ($replayKey === null) {
            return $result;
        }

        if ($this->replayStore->has($replayKey)) {
            throw new ReplayDetectedException(VerificationResult::failed(
                reason: FailureReason::ReplayDetected,
                message: 'Webhook replay detected.',
                timestamp: $result->timestamp,
                metadata: $result->metadata,
            ));
        }

        if (!$this->replayStore->acquireLock($replayKey, $this->lockTtlSeconds)) {
            throw new InFlightConflictException(VerificationResult::failed(
                reason: FailureReason::InFlightConflict,
                message: 'Webhook delivery is already being processed.',
                timestamp: $result->timestamp,
                metadata: $result->metadata,
            ));
        }

        return $result->withReplayKey($replayKey);
    }

    /**
     * Two-phase step 2a: marks verified delivery as processed (mark-on-success).
     */
    public function commit(VerificationResult $result): void
    {
        if ($this->replayStore === null || $result->replayKey === null) {
            return;
        }

        try {
            $this->replayStore->commit($result->replayKey, $this->replayTtlSeconds);
        } finally {
            $this->safeRelease($result->replayKey);
        }
    }

    /**
     * Two-phase step 2b: releases in-flight lock on failure so provider retries can proceed.
     */
    public function release(VerificationResult $result): void
    {
        if ($this->replayStore === null || $result->replayKey === null) {
            return;
        }

        $this->safeRelease($result->replayKey);
    }

    /**
     * Executes handler under mark-on-success replay protection.
     *
     * @template T
     * @param callable(WebhookRequest, VerificationResult): T $handler
     * @param (Closure(T): bool)|null $shouldCommit
     * @return T
     *
     * @throws VerificationFailedException
     */
    public function guard(WebhookRequest $request, callable $handler, ?Closure $shouldCommit = null): mixed
    {
        $result = $this->begin($request);

        try {
            $response = $handler($request, $result);
            $commit = $shouldCommit !== null ? $shouldCommit($response) : true;
        } catch (Throwable $e) {
            $this->release($result);
            throw $e;
        }

        if ($commit) {
            $this->commit($result);
        } else {
            $this->release($result);
        }

        return $response;
    }

    private function safeRelease(string $replayKey): void
    {
        if ($this->replayStore === null) {
            return;
        }

        try {
            $this->replayStore->releaseLock($replayKey);
        } catch (Throwable) {
            // Suppress lock-release failures so the caller's original exception/response is never masked.
        }
    }
}
