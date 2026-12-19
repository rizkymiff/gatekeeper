<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper;

final readonly class VerificationResult
{
    /**
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public bool $valid,
        public ?FailureReason $reason = null,
        public string $message = '',
        public ?int $timestamp = null,
        public ?string $signature = null,
        public ?string $replayKey = null,
        public array $metadata = [],
    ) {
    }

    /**
     * @param array<string, mixed> $metadata
     */
    public static function passed(
        ?int $timestamp = null,
        ?string $signature = null,
        ?string $replayKey = null,
        array $metadata = [],
    ): self {
        return new self(
            valid: true,
            reason: null,
            message: '',
            timestamp: $timestamp,
            signature: $signature,
            replayKey: $replayKey,
            metadata: $metadata,
        );
    }

    /**
     * @param array<string, mixed> $metadata
     */
    public static function failed(
        FailureReason $reason,
        string $message,
        ?int $timestamp = null,
        array $metadata = [],
    ): self {
        return new self(
            valid: false,
            reason: $reason,
            message: $message,
            timestamp: $timestamp,
            signature: null,
            replayKey: null,
            metadata: $metadata,
        );
    }

    public function withReplayKey(string $replayKey): self
    {
        return new self(
            valid: $this->valid,
            reason: $this->reason,
            message: $this->message,
            timestamp: $this->timestamp,
            signature: $this->signature,
            replayKey: $replayKey,
            metadata: $this->metadata,
        );
    }
}
