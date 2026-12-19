<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Tests\Unit\Verifier;

use PHPUnit\Framework\TestCase;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\FailureReason;
use RizkyMiff\Gatekeeper\Verifier\StaticTokenVerifier;
use RizkyMiff\Gatekeeper\WebhookRequest;

final class StaticTokenVerifierTest extends TestCase
{
    public function testValidatesStaticTokenWithRotationAndDoesNotLeakSecret(): void
    {
        $verifier = new StaticTokenVerifier(
            tokens: ['tok_new_secret', 'tok_old_secret'],
            headerName: 'X-Callback-Token',
        );

        $okOld = $verifier->verify(new WebhookRequest('{}', ['X-Callback-Token' => 'tok_old_secret']));
        self::assertTrue($okOld->valid);
        self::assertNull($okOld->signature);

        $okNew = $verifier->verify(new WebhookRequest('{}', ['x-callback-token' => 'tok_new_secret']));
        self::assertTrue($okNew->valid);

        $missing = $verifier->verify(new WebhookRequest('{}', []));
        self::assertFalse($missing->valid);
        self::assertSame(FailureReason::MissingSignature, $missing->reason);

        $wrong = $verifier->verify(new WebhookRequest('{}', ['X-Callback-Token' => 'wrong']));
        self::assertFalse($wrong->valid);
        self::assertSame(FailureReason::InvalidSignature, $wrong->reason);
        self::assertStringNotContainsString('tok_new_secret', $wrong->message);
        self::assertStringNotContainsString('tok_old_secret', $wrong->message);
    }

    public function testRejectsEmptyTokenWithConfigurationException(): void
    {
        $this->expectException(ConfigurationException::class);
        new StaticTokenVerifier(tokens: '  ', headerName: 'X-Callback-Token');
    }
}
