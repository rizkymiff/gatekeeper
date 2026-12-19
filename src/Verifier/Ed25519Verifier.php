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

final readonly class Ed25519Verifier implements VerifierInterface
{
    /** @var non-empty-list<string> */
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
            $rawKey = self::decodeKey($key, $keyEncoding);
            if ($rawKey === null || strlen($rawKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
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

        foreach ($candidates as $candidate) {
            $binarySig = $this->decodeSignature($candidate);
            if ($binarySig === null || strlen($binarySig) !== SODIUM_CRYPTO_SIGN_BYTES) {
                continue;
            }

            foreach ($this->publicKeys as $publicKey) {
                if (sodium_crypto_sign_verify_detached($binarySig, $payload, $publicKey)) {
                    $canonical = $this->encoding === 'hex'
                        ? strtolower(bin2hex($binarySig))
                        : base64_encode($binarySig);

                    return VerificationResult::passed(
                        timestamp: $parsedTimestamp,
                        signature: $canonical,
                        metadata: ['algorithm' => 'ed25519'],
                    );
                }
            }
        }

        return VerificationResult::failed(
            reason: FailureReason::InvalidSignature,
            message: 'Ed25519 webhook signature verification failed.',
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

        return $trimmed !== '' ? [$trimmed] : [];
    }

    private function decodeSignature(string $candidate): ?string
    {
        if ($this->encoding === 'base64') {
            $decoded = base64_decode($candidate, true);

            return $decoded !== false ? $decoded : null;
        }

        if (strlen($candidate) % 2 !== 0 || !ctype_xdigit($candidate)) {
            return null;
        }

        $decoded = hex2bin($candidate);

        return $decoded !== false ? $decoded : null;
    }

    private static function decodeKey(string $key, string $encoding): ?string
    {
        if ($encoding === 'raw') {
            return $key;
        }

        $trimmed = trim($key);
        if ($trimmed === '') {
            return null;
        }

        if ($encoding === 'base64') {
            $decoded = base64_decode($trimmed, true);

            return $decoded !== false ? $decoded : null;
        }

        if (strlen($trimmed) % 2 !== 0 || !ctype_xdigit($trimmed)) {
            return null;
        }

        $decoded = hex2bin($trimmed);

        return $decoded !== false ? $decoded : null;
    }
}
