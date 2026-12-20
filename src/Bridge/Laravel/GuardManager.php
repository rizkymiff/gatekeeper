<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Laravel;

use Closure;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use RizkyMiff\Gatekeeper\Exception\ConfigurationException;
use RizkyMiff\Gatekeeper\Replay\DefaultReplayKeyResolver;
use RizkyMiff\Gatekeeper\Replay\ReplayKeyResolverInterface;
use RizkyMiff\Gatekeeper\Replay\ReplayStoreInterface;
use RizkyMiff\Gatekeeper\Verifier\AsymmetricVerifier;
use RizkyMiff\Gatekeeper\Verifier\Ed25519Verifier;
use RizkyMiff\Gatekeeper\Verifier\HmacVerifier;
use RizkyMiff\Gatekeeper\Verifier\StaticTokenVerifier;
use RizkyMiff\Gatekeeper\Verifier\VerifierInterface;
use RizkyMiff\Gatekeeper\WebhookGuard;

/**
 * Octane-safe guard manager: stores only immutable guard definitions and factory closures,
 * never holding per-request mutable state.
 */
final class GuardManager
{
    /** @var array<string, Closure(): WebhookGuard> */
    private array $customFactories = [];

    /** @var array<string, WebhookGuard> */
    private array $resolved = [];

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private readonly array $config,
        private readonly ?CacheFactory $cacheFactory = null,
    ) {
    }

    /**
     * Register a custom named guard factory.
     *
     * @param Closure(): WebhookGuard $factory
     */
    public function extend(string $name, Closure $factory): void
    {
        $this->customFactories[$name] = $factory;
        unset($this->resolved[$name]);
    }

    public function guard(string $name = 'default'): WebhookGuard
    {
        if (isset($this->customFactories[$name])) {
            return ($this->customFactories[$name])();
        }

        if (isset($this->resolved[$name])) {
            return $this->resolved[$name];
        }

        $guards = $this->config['guards'] ?? null;
        if (!is_array($guards) || !isset($guards[$name]) || !is_array($guards[$name])) {
            throw new ConfigurationException(sprintf('Gatekeeper guard "%s" is not configured.', $name));
        }

        /** @var array<string, mixed> $guardConfig */
        $guardConfig = $guards[$name];

        return $this->resolved[$name] = $this->buildGuard($name, $guardConfig);
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private function buildGuard(string $name, array $cfg): WebhookGuard
    {
        $verifier = $this->buildVerifier($cfg);
        $replayConfig = isset($cfg['replay_cache']) && is_array($cfg['replay_cache']) ? $cfg['replay_cache'] : [];
        $replayEnabled = (bool) ($replayConfig['enabled'] ?? true);

        $replayStore = null;
        if ($replayEnabled) {
            if (isset($replayConfig['instance']) && $replayConfig['instance'] instanceof ReplayStoreInterface) {
                $replayStore = $replayConfig['instance'];
            } elseif ($this->cacheFactory !== null) {
                $storeName = isset($replayConfig['store']) && is_string($replayConfig['store']) ? $replayConfig['store'] : null;
                $prefix = isset($replayConfig['prefix']) && is_string($replayConfig['prefix']) ? $replayConfig['prefix'] : sprintf('gatekeeper:%s:', $name);
                $replayStore = new LaravelCacheReplayStore($this->cacheFactory, $storeName, $prefix);
            } else {
                throw new ConfigurationException('Replay cache is enabled but no Laravel CacheFactory or ReplayStoreInterface was provided.');
            }
        }

        $keyResolver = isset($replayConfig['key_resolver']) && $replayConfig['key_resolver'] instanceof ReplayKeyResolverInterface
            ? $replayConfig['key_resolver']
            : new DefaultReplayKeyResolver();

        $replayTtl = $this->extractInt($replayConfig['ttl'] ?? null, 86400, 'replay_cache.ttl');
        $lockTtl = $this->extractInt($replayConfig['lock_ttl'] ?? null, 30, 'replay_cache.lock_ttl');

        return new WebhookGuard(
            verifier: $verifier,
            replayStore: $replayStore,
            keyResolver: $keyResolver,
            replayTtlSeconds: $replayTtl,
            lockTtlSeconds: $lockTtl,
        );
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private function buildVerifier(array $cfg): VerifierInterface
    {
        if (isset($cfg['verifier']) && $cfg['verifier'] instanceof VerifierInterface) {
            return $cfg['verifier'];
        }

        $driver = isset($cfg['driver']) && is_string($cfg['driver']) ? strtolower($cfg['driver']) : 'hmac';

        return match ($driver) {
            'hmac' => new HmacVerifier(
                secrets: $this->extractStringList($cfg['secrets'] ?? '', 'secrets'),
                signatureHeader: $this->extractString($cfg['signature_header'] ?? 'X-Signature', 'signature_header'),
                algorithm: $this->extractString($cfg['algorithm'] ?? 'sha256', 'algorithm'),
                encoding: $this->extractString($cfg['encoding'] ?? 'hex', 'encoding'),
                signaturePrefix: $this->extractString($cfg['signature_prefix'] ?? '', 'signature_prefix'),
                timestampHeader: isset($cfg['timestamp_header']) && is_string($cfg['timestamp_header']) ? $cfg['timestamp_header'] : null,
                timestampToleranceSeconds: $this->extractInt($cfg['timestamp_tolerance'] ?? null, 300, 'timestamp_tolerance'),
            ),
            'asymmetric' => new AsymmetricVerifier(
                publicKeys: $this->extractStringList($cfg['public_keys'] ?? '', 'public_keys'),
                signatureHeader: $this->extractString($cfg['signature_header'] ?? 'X-Signature', 'signature_header'),
                algorithm: isset($cfg['algorithm']) && (is_int($cfg['algorithm']) || is_string($cfg['algorithm'])) ? $cfg['algorithm'] : OPENSSL_ALGO_SHA256,
                encoding: $this->extractString($cfg['encoding'] ?? 'base64', 'encoding'),
                timestampHeader: isset($cfg['timestamp_header']) && is_string($cfg['timestamp_header']) ? $cfg['timestamp_header'] : null,
                timestampToleranceSeconds: $this->extractInt($cfg['timestamp_tolerance'] ?? null, 300, 'timestamp_tolerance'),
            ),
            'ed25519' => new Ed25519Verifier(
                publicKeys: $this->extractStringList($cfg['public_keys'] ?? '', 'public_keys'),
                signatureHeader: $this->extractString($cfg['signature_header'] ?? 'X-Signature-Ed25519', 'signature_header'),
                encoding: $this->extractString($cfg['encoding'] ?? 'hex', 'encoding'),
                keyEncoding: $this->extractString($cfg['key_encoding'] ?? 'hex', 'key_encoding'),
                timestampHeader: isset($cfg['timestamp_header']) && is_string($cfg['timestamp_header']) ? $cfg['timestamp_header'] : null,
                timestampToleranceSeconds: $this->extractInt($cfg['timestamp_tolerance'] ?? null, 300, 'timestamp_tolerance'),
            ),
            'static_token' => new StaticTokenVerifier(
                tokens: $this->extractStringList($cfg['tokens'] ?? '', 'tokens'),
                headerName: $this->extractString($cfg['header'] ?? 'X-Callback-Token', 'header'),
            ),
            default => throw new ConfigurationException(sprintf('Unsupported Gatekeeper verifier driver "%s".', $driver)),
        };
    }

    private function extractInt(mixed $value, int $default, string $field): int
    {
        if ($value === null || $value === '') {
            return $default;
        }

        if (is_int($value)) {
            return $value;
        }

        if (is_string($value) && preg_match('/^-?[0-9]+$/', trim($value)) === 1) {
            return (int) trim($value);
        }

        throw new ConfigurationException(sprintf('Gatekeeper config "%s" must be an integer.', $field));
    }

    private function extractString(mixed $value, string $field): string
    {
        if (!is_string($value)) {
            throw new ConfigurationException(sprintf('Gatekeeper config "%s" must be a string.', $field));
        }

        return $value;
    }

    /**
     * @return string|list<string>
     */
    private function extractStringList(mixed $value, string $field): string|array
    {
        if (is_string($value)) {
            return $value;
        }

        if (is_array($value)) {
            $out = [];
            foreach ($value as $item) {
                if (!is_string($item)) {
                    throw new ConfigurationException(sprintf('Gatekeeper config "%s" must contain only strings.', $field));
                }
                $out[] = $item;
            }

            return $out;
        }

        throw new ConfigurationException(sprintf('Gatekeeper config "%s" must be a string or list of strings.', $field));
    }
}
