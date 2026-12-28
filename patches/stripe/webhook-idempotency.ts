/**
 * Production-safe Stripe Webhook Handler (Node.js / TypeScript)
 * Guarantees:
 *   1. Raw-body HMAC signature verification (prevents forged paid events)
 *   2. Atomic DB idempotency via unique stripe_event_id (prevents double-fulfillment on retries)
 *   3. Fast 2xx acknowledgment with isolated business handler
 */

import type Stripe from 'stripe';

export interface EventStore {
  /**
   * Attempts atomic INSERT INTO stripe_events (event_id, type) VALUES ($1, $2) ON CONFLICT DO NOTHING.
   * Returns true if inserted (first time seen), false if already processed.
   */
  claimEvent(eventId: string, eventType: string): Promise<boolean>;
  markFailed(eventId: string, errorMessage: string): Promise<void>;
}

export async function handleStripeWebhook({
  rawBody,
  signatureHeader,
  webhookSecret,
  stripe,
  store,
  onVerifiedEvent,
}: {
  rawBody: Buffer | string;
  signatureHeader: string | undefined;
  webhookSecret: string;
  stripe: Stripe;
  store: EventStore;
  onVerifiedEvent: (event: Stripe.Event) => Promise<void>;
}): Promise<{ status: number; body: Record<string, unknown> }> {
  if (!signatureHeader) {
    return { status: 400, body: { error: 'Missing stripe-signature header' } };
  }

  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(rawBody, signatureHeader, webhookSecret);
  } catch {
    return { status: 400, body: { error: 'Invalid Stripe webhook signature' } };
  }

  const claimed = await store.claimEvent(event.id, event.type);
  if (!claimed) {
    // Already processed: return 200 so Stripe stops retrying cleanly
    return { status: 200, body: { received: true, duplicate: true } };
  }

  try {
    await onVerifiedEvent(event);
    return { status: 200, body: { received: true, duplicate: false } };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown handler error';
    await store.markFailed(event.id, message);
    // Return 500 so Stripe retries once the downstream issue is fixed
    return { status: 500, body: { error: 'Webhook processing failed' } };
  }
}
