<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Verifier;

use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\VerificationResult;
use RizkyMiff\Gatekeeper\WebhookRequest;

final readonly class StaticTokenVerifier implements VerifierInterface
{
    /** @var non-empty-list<string> */
    private array $tokens;

    /**
     * @param string|list<string> $tokens
     */
    public function __construct(
        string|array $tokens,
        private string $headerName,
    ) {
        if (trim($this->headerName) === '') {
            throw new ConfigurationException('Token header name must not be empty.');
        }

        $list = is_array($tokens) ? array_values($tokens) : [$tokens];
        $valid = [];
        foreach ($list as $token) {
            if (trim($token) === '') {
                throw new ConfigurationException('Static token must not be empty.');
            }
            $valid[] = $token;
        }

        if ($valid === []) {
            throw new ConfigurationException('At least one static token must be provided.');
        }

        $this->tokens = $valid;
    }

    public function verify(WebhookRequest $request): VerificationResult
    {
        $provided = $request->header($this->headerName);
        if ($provided === null || trim($provided) === '') {
            return VerificationResult::failed(
                reason: FailureReason::MissingSignature,
                message: 'Missing webhook authentication token header.',
            );
        }

        $trimmed = trim($provided);
        foreach ($this->tokens as $expected) {
            if (hash_equals($expected, $trimmed)) {
                return VerificationResult::passed(
                    signature: null,
                    metadata: ['algorithm' => 'static_token'],
                );
            }
        }

        return VerificationResult::failed(
            reason: FailureReason::InvalidSignature,
            message: 'Invalid webhook authentication token.',
        );
    }
}
