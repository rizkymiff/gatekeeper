<p align="center">
  <img src=".github/assets/banner.png" alt="gatekeeper: Inbound Webhook Signature and Replay Guard for PHP 8.2+" width="1280" height="640">
</p>

# `rizkymiff/gatekeeper`

> _Gatekeeper_: Generic inbound webhook signature guard and failover-safe, mark-on-success replay-cache with thin native bridges for **Laravel (Octane-safe)**, **Symfony**, **CodeIgniter 4**, and **PSR-15**.

## Why Gatekeeper?

- **Zero runtime dependencies** (`php: ^8.2`). No forced database migrations, Eloquent models, or queue workers just to verify an inbound webhook.
- **Generic, extensible verifiers:**
  - `HmacVerifier` (`sha256`, `sha512`, or any `hash_hmac_algos()`, hex/base64, prefix stripping, custom payload builders, combined `k=v` header extractors, secret rotation)
  - `AsymmetricVerifier` (RSA / ECDSA via `ext-openssl`, key rotation)
  - `Ed25519Verifier` (via `ext-sodium`, key rotation)
  - `StaticTokenVerifier` (constant-time `hash_equals()`, token rotation)
  - Clean `VerifierInterface` for custom or provider-specific verifiers.
- **Mark-on-success Replay-Cache (Failover-Safe & Fail-Closed):**
  - Acquires a short in-flight lock during handler execution.
  - Commits the replay key **only when the handler succeeds (`2xx`)**; releases the lock on `5xx` or uncaught exceptions so legitimate provider retries succeed.
  - **Failover-safe manual resends:** Replay keys are derived from verified `timestamp + signature` by default (or explicitly opted-in signed delivery ID headers), **never raw body content alone**. Manual resends with identical payloads and fresh timestamps/signatures are never falsely blocked. For exact-signature or exact-ID resends, call `$store->forget($key)`.
  - **Fail-closed:** Backing store outages throw `ReplayStoreException` (HTTP `500`), prompting providers to retry once cache/Redis recovers.
- **Native Framework Bridges:** Laravel (Octane-safe), Symfony (`#[VerifyWebhook]` attribute + subscriber), CodeIgniter 4 (`FilterInterface`), and PSR-15.

## Installation

```bash
composer require rizkymiff/gatekeeper
```

## Quickstart

### 1. Vanilla PHP

```php
use RizkyMiff\Gatekeeper\Replay\InMemoryReplayStore;
use RizkyMiff\Gatekeeper\Verifier\HmacVerifier;
use RizkyMiff\Gatekeeper\WebhookGuard;
use RizkyMiff\Gatekeeper\WebhookRequest;

$guard = new WebhookGuard(
    verifier: new HmacVerifier(
        secrets: [$_ENV['WEBHOOK_SECRET_NEW'], $_ENV['WEBHOOK_SECRET_OLD']],
        signatureHeader: 'X-Signature',
        timestampHeader: 'X-Timestamp',
        timestampToleranceSeconds: 300,
    ),
    replayStore: new InMemoryReplayStore(), // Use Psr16ReplayStore / Redis in production
);

$response = $guard->guard(
    WebhookRequest::fromGlobals(),
    static fn (WebhookRequest $req) => processOrderWebhook($req->rawBody),
);
```

### 2. Laravel (Octane-Safe)

Publish the config file:

```bash
php artisan vendor:publish --tag=gatekeeper-config
```

Attach the middleware to your webhook routes:

```php
Route::post('/webhooks/payments', PaymentWebhookController::class)
    ->middleware('gatekeeper:default');
```

> **Laravel Octane Note:** All Gatekeeper verifiers, `WebhookGuard`, `GuardManager`, and `WebhookGuardMiddleware` are stateless with zero per-request mutable state, and `LaravelCacheReplayStore` resolves the cache repository lazily via `CacheFactory::store()`. In Octane production, always configure a shared cache store (such as `redis`) rather than an in-memory per-worker store.

### 3. Symfony

Register your named `WebhookGuard` instances in `GuardRegistry` and `WebhookGuardSubscriber` in `services.yaml`, then annotate your controller method or class:

```php
use RizkyMiff\Gatekeeper\Bridge\Symfony\Attribute\VerifyWebhook;
use Symfony\Component\HttpFoundation\Response;

final class PaymentWebhookController
{
    #[VerifyWebhook(guard: 'default')]
    public function __invoke(): Response
    {
        return new Response('ok', 200);
    }
}
```

### 4. CodeIgniter 4

Create `App\Config\Gatekeeper` extending `RizkyMiff\Gatekeeper\Bridge\CodeIgniter4\GatekeeperConfig` and register `WebhookGuardFilter` in `app/Config/Filters.php`:

```php
// app/Config/Filters.php
public array $aliases = [
    'gatekeeper' => \RizkyMiff\Gatekeeper\Bridge\CodeIgniter4\WebhookGuardFilter::class,
];

// app/Config/Routes.php
$routes->post('webhooks/payments', 'PaymentWebhook::handle', ['filter' => 'gatekeeper:default']);
```

### 5. PSR-15

```php
use RizkyMiff\Gatekeeper\Bridge\Psr15\WebhookGuardMiddleware;

$middleware = new WebhookGuardMiddleware($guard, $psr17ResponseFactory);
```

## Failover & Manual Resends

If a webhook returns `200 OK` due to a controller bug and you later ask the provider to resend it:

1. **Provider resends with a fresh timestamp+signature (most providers):** Gatekeeper automatically allows it even though the body payload is identical.
2. **Provider resends with the exact same signed delivery ID or signature:** Unblock that specific key explicitly:
   ```php
   $guard->replayStore()?->forget($result->replayKey);
   ```

### Security & Concurrency Notes

- **Delivery ID headers (`DefaultReplayKeyResolver`):** By default `idHeaders` is empty (`[]`) so Gatekeeper derives replay keys strictly from the verified `timestamp + signature`. Only pass `idHeaders` (e.g. `new DefaultReplayKeyResolver(idHeaders: ['webhook-id'])`) when your provider includes that header in its signed payload.
- **Atomic in-flight locking:** `LaravelCacheReplayStore` (via `Cache::add`) and `SymfonyCacheReplayStore` (when passed a Symfony `LockFactory`) provide atomic in-flight locks. `Psr16ReplayStore` and `CodeIgniterCacheReplayStore` rely on interfaces without atomic add-if-absent and offer best-effort in-flight locking.

## Testing & Static Analysis

```bash
composer validate --strict
vendor/bin/phpunit
vendor/bin/phpstan analyse
```

## License

MIT. See [LICENSE](LICENSE).
