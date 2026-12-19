<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Verifier;

use Closure;
use RizkyMiff\Gatekeeper\Clock\ClockInterface;
use RizkyMiff\Gatekeeper\Clock\SystemClock;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\Verifier\Support\VerifierHelpers;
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

        VerifierHelpers::assertValidTimestampHeader($this->timestampHeader);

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
        $ts = VerifierHelpers::resolveTimestamp(
            $request,
            $this->timestampHeader,
            $this->timestampToleranceSeconds,
            $this->timestampExtractor,
            $this->clock,
        );
        if ($ts['error'] !== null) {
            return $ts['error'];
        }

        $signatureHeaderValue = $request->header($this->signatureHeader);
        if ($signatureHeaderValue === null || trim($signatureHeaderValue) === '') {
            return VerificationResult::failed(
                reason: FailureReason::MissingSignature,
                message: 'Missing webhook signature header.',
                timestamp: $ts['parsed'],
            );
        }

        $candidates = VerifierHelpers::extractCandidates(
            $signatureHeaderValue,
            $this->signatureExtractor,
            $this->signaturePrefix,
        );
        if ($candidates === []) {
            return VerificationResult::failed(
                reason: FailureReason::InvalidSignature,
                message: 'Webhook signature header could not be parsed.',
                timestamp: $ts['parsed'],
            );
        }

        $payload = VerifierHelpers::buildSignedPayload($request, $ts['raw'], $this->signedPayloadBuilder);

        foreach ($this->secrets as $secret) {
            $rawDigest = hash_hmac($this->algorithm, $payload, $secret, true);
            $expected = $this->encoding === 'hex'
                ? strtolower(bin2hex($rawDigest))
                : base64_encode($rawDigest);

            foreach ($candidates as $candidate) {
                $normalizedCandidate = $this->encoding === 'hex' ? strtolower($candidate) : $candidate;
                if ($normalizedCandidate !== '' && hash_equals($expected, $normalizedCandidate)) {
                    return VerificationResult::passed(
                        timestamp: $ts['parsed'],
                        signature: $normalizedCandidate,
                        metadata: ['algorithm' => $this->algorithm],
                    );
                }
            }
        }

        return VerificationResult::failed(
            reason: FailureReason::InvalidSignature,
            message: 'Webhook signature verification failed.',
            timestamp: $ts['parsed'],
        );
    }
}
