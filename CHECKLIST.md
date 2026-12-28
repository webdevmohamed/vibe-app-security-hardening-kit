# Production Security & Hardening Checklist (AI-Generated & Laravel/Node Apps)

Use this checklist alongside `vibe-audit` before launching any Lovable, Bolt, Replit, Cursor, or legacy Laravel/Node app to paying customers.

---

## 1. Supabase & PostgreSQL Row Level Security (RLS)
- [ ] Run the diagnostic `pg_tables` query in [`patches/supabase/01_rls_hardening.sql`](./patches/supabase/01_rls_hardening.sql) and verify **0 unprotected tables** in `public`.
- [ ] Enable `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on all user/tenant tables.
- [ ] Remove wildcard policies (`USING (true)` / `WITH CHECK (true)`) on write operations.
- [ ] Revoke unnecessary `anon` write privileges (`INSERT`, `UPDATE`, `DELETE`).
- [ ] Add B-tree indexes on `user_id` / `org_id` columns referenced inside RLS predicates.

## 2. Secrets & Environment Hygiene
- [ ] Confirm zero `SERVICE_ROLE`, `STRIPE_SECRET`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` values use client-exposed prefixes (`VITE_`, `NEXT_PUBLIC_`, `NUXT_PUBLIC_`).
- [ ] Verify `.env` is excluded in `.gitignore` and never committed to Git history.
- [ ] Rotate any credential that was ever pasted into client code, AI chat logs, or unencrypted CI logs.
- [ ] Enforce `APP_DEBUG=false` in production Laravel environments.

## 3. Stripe Billing & Webhook Reliability
- [ ] Verify every webhook payload with `constructEvent()` using the **raw unparsed request body** and `Stripe-Signature` header.
- [ ] Persist every processed `stripe_event_id` in a table with a `UNIQUE` index (see [`patches/stripe/webhook-idempotency.ts`](./patches/stripe/webhook-idempotency.ts) and [`patches/stripe/StripeWebhookController.php`](./patches/stripe/StripeWebhookController.php)).
- [ ] Dispatch heavy fulfillment work (emails, PDFs, provisioning) asynchronously so the webhook returns `200 OK` in `<2s`.
- [ ] Never trust client-supplied prices or subscription tiers — validate against server-side Stripe Price IDs.

## 4. Laravel & Node.js Hardening
- [ ] Replace raw SQL string interpolation with parameterized queries or ORM bindings.
- [ ] Replace `$guarded = []` with explicit `$fillable` allowlists on Eloquent models.
- [ ] Restrict CORS `allowed_origins` to explicit domains when credentials/cookies are enabled.
- [ ] Add strict per-user & per-IP rate limiting on AI/LLM endpoints (`patches/laravel/security-headers-and-throttle.php`) to prevent API credit drain.
- [ ] Set production security headers (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).

## 5. PHP 8.2→8.4 & Laravel 12→13 EOL Readiness
- [ ] Audit `composer.json` for EOL PHP (`<=8.2`, security EOL Dec 31, 2026) and outdated Laravel (`<=11` or `12`, security EOL Feb 2027).
- [ ] Run automated regression tests covering auth, checkout, and webhook flows before upgrading runtime containers.
- [ ] Deploy with non-root Docker containers, internal DB networking, and healthchecks ([`patches/docker/docker-compose.hardened.yml`](./patches/docker/docker-compose.hardened.yml)).
