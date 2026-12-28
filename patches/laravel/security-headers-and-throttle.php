<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Symfony\Component\HttpFoundation\Response;

/**
 * Production Security Headers & AI Endpoint Rate Limiter for Laravel 12/13.
 * Protects LLM/OpenAI/Claude endpoints against runaway token drain and abuse.
 */
final class SecurityHeadersMiddleware
{
    public function handle(Request $request, Closure $next): Response
    {
        /** @var Response $response */
        $response = $next($request);

        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
        $response->headers->set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

        if ($request->isSecure()) {
            $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        }

        return $response;
    }

    /**
     * Call from AppServiceProvider::boot() to throttle costly AI routes.
     */
    public static function registerAiRateLimiters(): void
    {
        RateLimiter::for('ai-endpoints', static function (Request $request): array {
            $key = $request->user()?->getAuthIdentifier() ?: $request->ip();

            return [
                Limit::perMinute(10)->by("ai-min:{$key}"),
                Limit::perDay(150)->by("ai-day:{$key}"),
            ];
        });
    }
}
