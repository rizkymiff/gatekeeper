<?php

declare(strict_types=1);

namespace RizkyMiff\Gatekeeper\Bridge\Laravel;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Container\Container;
use Illuminate\Support\ServiceProvider;

final class GatekeeperServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/config/gatekeeper.php', 'gatekeeper');

        $this->app->singleton(GuardManager::class, static function (Container $app): GuardManager {
            /** @var array<string, mixed> $config */
            $config = [];
            if ($app->bound('config')) {
                $configRepo = $app->make('config');
                if (is_object($configRepo) && method_exists($configRepo, 'get')) {
                    $raw = $configRepo->get('gatekeeper', []);
                    if (is_array($raw)) {
                        /** @var array<string, mixed> $raw */
                        $config = $raw;
                    }
                }
            }

            $cacheFactory = $app->bound(CacheFactory::class) ? $app->make(CacheFactory::class) : null;

            return new GuardManager(
                config: $config,
                cacheFactory: $cacheFactory instanceof CacheFactory ? $cacheFactory : null,
            );
        });
    }

    public function boot(): void
    {
        if (method_exists($this->app, 'runningInConsole') && $this->app->runningInConsole()) {
            $configPath = function_exists('config_path') ? config_path('gatekeeper.php') : 'config/gatekeeper.php';
            $this->publishes([
                __DIR__ . '/config/gatekeeper.php' => $configPath,
            ], 'gatekeeper-config');
        }

        if ($this->app->bound('router')) {
            $router = $this->app->make('router');
            if (is_object($router) && method_exists($router, 'aliasMiddleware')) {
                $router->aliasMiddleware('gatekeeper', WebhookGuardMiddleware::class);
            }
        }
    }
}
