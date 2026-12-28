<?php

declare(strict_types=1);

namespace App\Http\Controllers\Webhooks;

use App\Jobs\ProcessStripeEvent;
use App\Models\StripeWebhookEvent;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Stripe\Exception\SignatureVerificationException;
use Stripe\Webhook;
use UnexpectedValueException;

/**
 * Hardened Laravel 12/13 Stripe Webhook Controller.
 * Requires a `stripe_webhook_events` table with a UNIQUE index on `stripe_event_id`.
 */
final class StripeWebhookController
{
    public function __invoke(Request $request): JsonResponse
    {
        $signature = $request->header('Stripe-Signature');
        $secret = (string) config('services.stripe.webhook_secret');

        if (! $signature || $secret === '') {
            return response()->json(['error' => 'Webhook signature configuration invalid'], 400);
        }

        try {
            $event = Webhook::constructEvent(
                $request->getContent(),
                $signature,
                $secret
            );
        } catch (UnexpectedValueException|SignatureVerificationException) {
            return response()->json(['error' => 'Invalid Stripe signature'], 400);
        }

        try {
            // Atomic deduplication backed by DB unique constraint on stripe_event_id
            $record = StripeWebhookEvent::query()->create([
                'stripe_event_id' => $event->id,
                'event_type' => $event->type,
                'payload' => $event->toArray(),
                'status' => 'queued',
            ]);
        } catch (UniqueConstraintViolationException) {
            return response()->json(['received' => true, 'duplicate' => true], 200);
        }

        // Process asynchronously to respond well within Stripe's timeout window
        ProcessStripeEvent::dispatch($record->id);

        return response()->json(['received' => true, 'duplicate' => false], 200);
    }
}
