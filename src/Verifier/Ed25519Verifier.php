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

final readonly class Ed25519Verifier implements VerifierInterface
{
    /** @var non-empty-list<non-empty-string> */
    private array $publicKeys;
    private ClockInterface $clock;

    /**
     * @param string|list<string> $publicKeys
     * @param (Closure(WebhookRequest, ?string): string)|null $signedPayloadBuilder
     * @param (Closure(string): list<string>)|null $signatureExtractor
     * @param (Closure(string): ?string)|null $timestampExtractor
     */
    public function __construct(
        string|array $publicKeys,
        private string $signatureHeader,
        private string $encoding = 'hex',
        string $keyEncoding = 'hex',
        private ?string $timestampHeader = null,
        private int $timestampToleranceSeconds = 300,
        private ?Closure $signedPayloadBuilder = null,
        private ?Closure $signatureExtractor = null,
        private ?Closure $timestampExtractor = null,
        ?ClockInterface $clock = null,
    ) {
        if (!extension_loaded('sodium')) {
            throw new ConfigurationException('The sodium extension is required to use Ed25519Verifier.');
        }

        if (trim($this->signatureHeader) === '') {
            throw new ConfigurationException('Signature header name must not be empty.');
        }

        VerifierHelpers::assertValidTimestampHeader($this->timestampHeader);

        if ($this->encoding !== 'hex' && $this->encoding !== 'base64') {
            throw new ConfigurationException(sprintf('Unsupported signature encoding "%s". Expected "hex" or "base64".', $this->encoding));
        }

        if ($keyEncoding !== 'hex' && $keyEncoding !== 'base64' && $keyEncoding !== 'raw') {
            throw new ConfigurationException(sprintf('Unsupported key encoding "%s". Expected "hex", "base64", or "raw".', $keyEncoding));
        }

        if ($this->timestampToleranceSeconds < 0) {
            throw new ConfigurationException('Timestamp tolerance seconds must be >= 0.');
        }

        $list = is_array($publicKeys) ? array_values($publicKeys) : [$publicKeys];
        $decodedKeys = [];
        foreach ($list as $key) {
            $rawKey = $keyEncoding === 'raw' ? $key : VerifierHelpers::decodeBinary(trim($key), $keyEncoding);
            if ($rawKey === null || $rawKey === '' || strlen($rawKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                throw new ConfigurationException('Invalid Ed25519 public key (expected 32 bytes).');
            }
            $decodedKeys[] = $rawKey;
        }

        if ($decodedKeys === []) {
            throw new ConfigurationException('At least one Ed25519 public key must be provided.');
        }

        $this->publicKeys = $decodedKeys;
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

        $candidates = VerifierHelpers::extractCandidates($signatureHeaderValue, $this->signatureExtractor);
        if ($candidates === []) {
            return VerificationResult::failed(
                reason: FailureReason::InvalidSignature,
                message: 'Webhook signature header could not be parsed.',
                timestamp: $ts['parsed'],
            );
        }

        $payload = VerifierHelpers::buildSignedPayload($request, $ts['raw'], $this->signedPayloadBuilder);

        foreach ($candidates as $candidate) {
            $binarySig = VerifierHelpers::decodeBinary($candidate, $this->encoding);
            if ($binarySig === null || strlen($binarySig) !== SODIUM_CRYPTO_SIGN_BYTES) {
                continue;
            }

            foreach ($this->publicKeys as $publicKey) {
                if (sodium_crypto_sign_verify_detached($binarySig, $payload, $publicKey)) {
                    $canonical = $this->encoding === 'hex'
                        ? strtolower(bin2hex($binarySig))
                        : base64_encode($binarySig);

                    return VerificationResult::passed(
                        timestamp: $ts['parsed'],
                        signature: $canonical,
                        metadata: ['algorithm' => 'ed25519'],
                    );
                }
            }
        }

        return VerificationResult::failed(
            reason: FailureReason::InvalidSignature,
            message: 'Ed25519 webhook signature verification failed.',
            timestamp: $ts['parsed'],
        );
    }
}
