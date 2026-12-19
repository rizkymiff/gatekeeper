<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Verifier;

use Closure;
use OpenSSLAsymmetricKey;
use RizkyMiff\Gatekeeper\Clock\ClockInterface;
use RizkyMiff\Gatekeeper\Clock\SystemClock;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\Verifier\Support\TimestampValidator;
use RizkyMiff\Gatekeeper\WebhookRequest;

final readonly class AsymmetricVerifier implements VerifierInterface
{
    /** @var non-empty-list<OpenSSLAsymmetricKey> */
    private array $publicKeys;
    private ClockInterface $clock;

    /**
     * @param string|list<string> $publicKeys PEM-encoded public keys
     * @param (Closure(WebhookRequest, ?string): string)|null $signedPayloadBuilder
     * @param (Closure(string): list<string>)|null $signatureExtractor
     * @param (Closure(string): ?string)|null $timestampExtractor
     */
    public function __construct(
        string|array $publicKeys,
        private string $signatureHeader,
        private int|string $algorithm = OPENSSL_ALGO_SHA256,
        private string $encoding = 'base64',
        private ?string $timestampHeader = null,
        private int $timestampToleranceSeconds = 300,
        private ?Closure $signedPayloadBuilder = null,
        private ?Closure $signatureExtractor = null,
        private ?Closure $timestampExtractor = null,
        ?ClockInterface $clock = null,
    ) {
        if (!extension_loaded('openssl')) {
            throw new ConfigurationException('The openssl extension is required to use AsymmetricVerifier.');
        }

        if (trim($this->signatureHeader) === '') {
            throw new ConfigurationException('Signature header name must not be empty.');
        }

        if ($this->encoding !== 'base64' && $this->encoding !== 'hex') {
            throw new ConfigurationException(sprintf('Unsupported signature encoding "%s". Expected "base64" or "hex".', $this->encoding));
        }

        if ($this->timestampToleranceSeconds < 0) {
            throw new ConfigurationException('Timestamp tolerance seconds must be >= 0.');
        }

        if (is_string($this->algorithm)) {
            $methods = openssl_get_md_methods(true);
            if (!in_array($this->algorithm, $methods, true) && !in_array(strtolower($this->algorithm), $methods, true)) {
                throw new ConfigurationException(sprintf('Unsupported OpenSSL digest algorithm "%s".', $this->algorithm));
            }
        } else {
            $validIntAlgos = [
                OPENSSL_ALGO_SHA1,
                OPENSSL_ALGO_SHA224,
                OPENSSL_ALGO_SHA256,
                OPENSSL_ALGO_SHA384,
                OPENSSL_ALGO_SHA512,
                OPENSSL_ALGO_MD5,
                OPENSSL_ALGO_MD4,
                OPENSSL_ALGO_RMD160,
            ];
            if (!in_array($this->algorithm, $validIntAlgos, true)) {
                throw new ConfigurationException(sprintf('Unsupported OpenSSL digest algorithm constant "%d".', $this->algorithm));
            }
        }

        $list = is_array($publicKeys) ? array_values($publicKeys) : [$publicKeys];
        $loaded = [];
        foreach ($list as $pem) {
            if (trim($pem) === '') {
                throw new ConfigurationException('Public key PEM must not be empty.');
            }
            $key = openssl_pkey_get_public($pem);
            if ($key === false) {
                throw new ConfigurationException('Invalid PEM public key provided to AsymmetricVerifier.');
            }
            $loaded[] = $key;
        }

        if ($loaded === []) {
            throw new ConfigurationException('At least one public key must be provided.');
        }

        $this->publicKeys = $loaded;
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
            if ($binarySig === null) {
                continue;
            }

            foreach ($this->publicKeys as $publicKey) {
                $verified = openssl_verify($payload, $binarySig, $publicKey, $this->algorithm);
                if ($verified === 1) {
                    $canonical = $this->encoding === 'hex'
                        ? strtolower(bin2hex($binarySig))
                        : base64_encode($binarySig);

                    return VerificationResult::passed(
                        timestamp: $parsedTimestamp,
                        signature: $canonical,
                        metadata: ['algorithm' => $this->algorithm],
                    );
                }

                if ($verified === -1) {
                    while (openssl_error_string() !== false) {
                        // Drain OpenSSL error queue in long-running workers.
                    }
                }
            }
        }

        return VerificationResult::failed(
            reason: FailureReason::InvalidSignature,
            message: 'Asymmetric webhook signature verification failed.',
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

            return $decoded !== false && $decoded !== '' ? $decoded : null;
        }

        if (strlen($candidate) % 2 !== 0 || !ctype_xdigit($candidate)) {
            return null;
        }

        $decoded = hex2bin($candidate);

        return $decoded !== false && $decoded !== '' ? $decoded : null;
    }
}
