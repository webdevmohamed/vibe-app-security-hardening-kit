# Production Security & Hardening Checklist

Checklist for auditing AI-generated apps (Lovable, Bolt, Replit, Cursor) and Laravel/Node.js backends before handling real customer traffic or billing.

---

## 1. Supabase and PostgreSQL Row Level Security (RLS)
- [ ] Run the `pg_tables` query in [`patches/supabase/01_rls_hardening.sql`](./patches/supabase/01_rls_hardening.sql) and verify 0 unprotected tables in `public`.
- [ ] Enable `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on all tenant/user tables.
- [ ] Remove wildcard policies (`USING (true)` / `WITH CHECK (true)`) on write operations.
- [ ] Revoke unnecessary `anon` write privileges (`INSERT`, `UPDATE`, `DELETE`).
- [ ] Add B-tree indexes on `user_id` / `org_id` columns referenced inside RLS policies.

## 2. Secrets and Environment Hygiene
- [ ] Confirm no `SERVICE_ROLE`, `STRIPE_SECRET`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` values use client-exposed prefixes (`VITE_`, `NEXT_PUBLIC_`, `NUXT_PUBLIC_`).
- [ ] Verify `.env` is in `.gitignore` and never committed to Git history.
- [ ] Rotate any key that was pasted into client code, chat logs, or unencrypted CI logs.
- [ ] Enforce `APP_DEBUG=false` in production Laravel configs.

## 3. Stripe Billing and Webhook Reliability
- [ ] Verify every webhook payload with `constructEvent()` using the raw unparsed request body and `Stripe-Signature` header.
- [ ] Persist every processed `stripe_event_id` in a table with a `UNIQUE` index (see [`patches/stripe/webhook-idempotency.ts`](./patches/stripe/webhook-idempotency.ts) and [`patches/stripe/StripeWebhookController.php`](./patches/stripe/StripeWebhookController.php)).
- [ ] Dispatch slow fulfillment work (emails, PDFs, provisioning) asynchronously so webhooks return `200 OK` within Stripe timeouts.
- [ ] Validate prices and plan tiers against server-side Stripe Price IDs rather than client request fields.

## 4. Laravel and Node.js Hardening
- [ ] Replace raw SQL string interpolation with parameterized queries or ORM bindings.
- [ ] Replace `$guarded = []` with explicit `$fillable` allowlists on Eloquent models.
- [ ] Restrict CORS `allowed_origins` to explicit domains when credentials/cookies are enabled.
- [ ] Add per-user and per-IP rate limiting on AI/LLM routes (`patches/laravel/security-headers-and-throttle.php`) to cap token spend under abuse.
- [ ] Set standard security headers (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).

## 5. PHP 8.2 to 8.4 and Laravel 12 to 13 EOL Readiness
- [ ] Audit `composer.json` for EOL PHP (`<=8.2`, security EOL Dec 31, 2026) and legacy Laravel (`<=11` or `12`, security EOL Feb 2027).
- [ ] Add regression tests covering auth, checkout, and webhook handlers before upgrading runtime containers.
- [ ] Run containers as non-root with private DB networking and healthchecks ([`patches/docker/docker-compose.hardened.yml`](./patches/docker/docker-compose.hardened.yml)).
