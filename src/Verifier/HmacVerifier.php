<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Verifier;

use Closure;
use RizkyMiff\Gatekeeper\Clock\ClockInterface;
use RizkyMiff\Gatekeeper\Clock\SystemClock;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\Verifier\Support\TimestampValidator;
use RizkyMiff\Gatekeeper\WebhookRequest;

final readonly class HmacVerifier implements VerifierInterface
{
    /** @var non-empty-list<string> */
    private array $secrets;
    private ClockInterface $clock;

    /**
     * @param string|list<string> $secrets
     * @param (Closure(WebhookRequest, ?string): string)|null $signedPayloadBuilder
     * @param (Closure(string): list<string>)|null $signatureExtractor
     * @param (Closure(string): ?string)|null $timestampExtractor
     */
    public function __construct(
        string|array $secrets,
        private string $signatureHeader,
        private string $algorithm = 'sha256',
        private string $encoding = 'hex',
        private string $signaturePrefix = '',
        private ?string $timestampHeader = null,
        private int $timestampToleranceSeconds = 300,
        private ?Closure $signedPayloadBuilder = null,
        private ?Closure $signatureExtractor = null,
        private ?Closure $timestampExtractor = null,
        ?ClockInterface $clock = null,
    ) {
        $list = is_array($secrets) ? array_values($secrets) : [$secrets];
        $validSecrets = [];
        foreach ($list as $secret) {
            if (trim($secret) === '') {
                throw new ConfigurationException('HMAC secret must not be empty.');
            }
            $validSecrets[] = $secret;
        }

        if ($validSecrets === []) {
            throw new ConfigurationException('At least one HMAC secret must be provided.');
        }

        if (trim($this->signatureHeader) === '') {
            throw new ConfigurationException('Signature header name must not be empty.');
        }

        if (!in_array($this->algorithm, hash_hmac_algos(), true)) {
            throw new ConfigurationException(sprintf('Unsupported HMAC algorithm "%s".', $this->algorithm));
        }

        if ($this->encoding !== 'hex' && $this->encoding !== 'base64') {
            throw new ConfigurationException(sprintf('Unsupported signature encoding "%s". Expected "hex" or "base64".', $this->encoding));
        }

        if ($this->timestampToleranceSeconds < 0) {
            throw new ConfigurationException('Timestamp tolerance seconds must be >= 0.');
        }

        $this->secrets = $validSecrets;
        $this->clock = $clock ?? new SystemClock();
    }

    public function verify(WebhookRequest $request): VerificationResult
    {
        $rawTimestamp = null;
        $parsedTimestamp = null;

        if ($this->timestampHeader !== null) {
            $headerValue = $request->header($this->timestampHeader);
            if ($headerValue !== null && $this->timestampExtractor !== null) {
                $rawTimestamp = ($this->timestampExtractor)($headerValue);
            } else {
                $rawTimestamp = $headerValue;
            }

            $tsResult = TimestampValidator::validate($rawTimestamp, $this->timestampToleranceSeconds, $this->clock);
            if (!$tsResult->valid) {
                return VerificationResult::failed(
                    reason: $tsResult->reason ?? FailureReason::InvalidTimestamp,
                    message: $tsResult->message,
                    timestamp: $tsResult->timestamp,
                );
            }
            $parsedTimestamp = $tsResult->timestamp;
            $rawTimestamp = $rawTimestamp !== null ? trim($rawTimestamp) : null;
        }

        $signatureHeaderValue = $request->header($this->signatureHeader);
        if ($signatureHeaderValue === null || trim($signatureHeaderValue) === '') {
            return VerificationResult::failed(
                reason: FailureReason::MissingSignature,
                message: 'Missing webhook signature header.',
                timestamp: $parsedTimestamp,
            );
        }

        $candidates = $this->extractCandidates($signatureHeaderValue);
        if ($candidates === []) {
            return VerificationResult::failed(
                reason: FailureReason::InvalidSignature,
                message: 'Webhook signature header could not be parsed.',
                timestamp: $parsedTimestamp,
            );
        }

        $payload = $this->signedPayloadBuilder !== null
            ? ($this->signedPayloadBuilder)($request, $rawTimestamp)
            : ($rawTimestamp !== null ? "{$rawTimestamp}.{$request->rawBody}" : $request->rawBody);

        foreach ($this->secrets as $secret) {
            $rawDigest = hash_hmac($this->algorithm, $payload, $secret, true);
            $expected = $this->encoding === 'hex'
                ? strtolower(bin2hex($rawDigest))
                : base64_encode($rawDigest);

            foreach ($candidates as $candidate) {
                $normalizedCandidate = $this->encoding === 'hex' ? strtolower($candidate) : $candidate;
                if ($normalizedCandidate !== '' && hash_equals($expected, $normalizedCandidate)) {
                    return VerificationResult::passed(
                        timestamp: $parsedTimestamp,
                        signature: $normalizedCandidate,
                        metadata: ['algorithm' => $this->algorithm],
                    );
                }
            }
        }

        return VerificationResult::failed(
            reason: FailureReason::InvalidSignature,
            message: 'Webhook signature verification failed.',
            timestamp: $parsedTimestamp,
        );
    }

    /**
     * @return list<string>
     */
    private function extractCandidates(string $headerValue): array
    {
        if ($this->signatureExtractor !== null) {
            $extracted = ($this->signatureExtractor)($headerValue);

            return array_values(array_filter(
                array_map(static fn (string $v): string => trim($v), $extracted),
                static fn (string $v): bool => $v !== '',
            ));
        }

        $trimmed = trim($headerValue);
        if ($this->signaturePrefix !== '') {
            if (!str_starts_with($trimmed, $this->signaturePrefix)) {
                return [];
            }
            $trimmed = substr($trimmed, strlen($this->signaturePrefix));
        }

        return $trimmed !== '' ? [$trimmed] : [];
    }
}
