# Vibe-App Security & Production Hardening Kit

An executable static security auditor (`vibe-audit`), drop-in production patches, and hardening checklist built specifically for **AI-generated / vibe-coded apps** (Lovable, Bolt, Replit, Cursor) and **Laravel / Node.js SaaS backends**.

Industry scans in 2025–2026 show that **44–45% of AI-generated code fails basic security checks** — most commonly exposing Supabase tables without Row Level Security (CVE-2025-48757), leaking service-role keys into client bundles, skipping Stripe webhook verification/idempotency, and running end-of-life PHP/Laravel stacks. This kit catches those failures in seconds and provides battle-tested fixes.

---

## Quickstart (Zero Dependencies · Node.js 20+)

```bash
# 1. Run the audit CLI against the intentionally vulnerable demo app
npm run demo

# 2. Generate a client-ready Markdown audit report
npm run demo:md

# 3. Scan any local project (optional --fail-on-high for CI/CD)
node bin/vibe-audit.mjs /path/to/your-app --fail-on-high

# 4. Run the automated test suite
npm test
```

---

## What `vibe-audit` Detects Automatically

| Rule ID | Severity | Vulnerability Pattern | Drop-In Fix Included |
| :---: | :---: | :--- | :--- |
| `SUPA-001` | **CRITICAL** | `CREATE TABLE` in `public` schema without `ENABLE ROW LEVEL SECURITY` | [`patches/supabase/01_rls_hardening.sql`](./patches/supabase/01_rls_hardening.sql) |
| `SUPA-002` | **HIGH** | Wildcard RLS policy (`USING (true)` / `WITH CHECK (true)`) | [`patches/supabase/01_rls_hardening.sql`](./patches/supabase/01_rls_hardening.sql) |
| `SEC-001` | **CRITICAL** | Secrets exposed via `VITE_` / `NEXT_PUBLIC_` / `NUXT_PUBLIC_` | [`CHECKLIST.md`](./CHECKLIST.md) |
| `SEC-002` | **CRITICAL** | Hardcoded live Stripe, OpenAI, or Anthropic keys in source | [`CHECKLIST.md`](./CHECKLIST.md) |
| `STRIPE-001` | **CRITICAL** | Stripe webhook missing raw-body HMAC `constructEvent()` check | [`patches/stripe/webhook-idempotency.ts`](./patches/stripe/webhook-idempotency.ts) · [`StripeWebhookController.php`](./patches/stripe/StripeWebhookController.php) |
| `STRIPE-002` | **HIGH** | Stripe webhook missing `event.id` idempotency deduplication | [`patches/stripe/webhook-idempotency.ts`](./patches/stripe/webhook-idempotency.ts) · [`StripeWebhookController.php`](./patches/stripe/StripeWebhookController.php) |
| `SQL-001` | **HIGH** | Raw SQL string interpolation / concatenation | [`CHECKLIST.md`](./CHECKLIST.md) |
| `CORS-001` | **HIGH** | Wildcard CORS (`*`) combined with `credentials: true` | [`patches/laravel/security-headers-and-throttle.php`](./patches/laravel/security-headers-and-throttle.php) |
| `LARAVEL-001` | **HIGH** | `APP_DEBUG=true` left enabled in config | [`patches/laravel/security-headers-and-throttle.php`](./patches/laravel/security-headers-and-throttle.php) |
| `LARAVEL-002` | **MEDIUM** | Eloquent `$guarded = []` disabling mass-assignment protection | [`CHECKLIST.md`](./CHECKLIST.md) |
| `EOL-001/002` | **MEDIUM** | End-of-life PHP (`<=8.2`, EOL Dec 2026) or legacy Laravel (`<=11`) | [`CHECKLIST.md`](./CHECKLIST.md) |

---

## Repository Structure

```text
vibe-app-security-hardening-kit/
├── bin/
│   └── vibe-audit.mjs                        # Executable CLI (--json, --markdown, --fail-on-high)
├── src/
│   └── auditor.mjs                           # Zero-dependency recursive security scanner
├── patches/
│   ├── supabase/01_rls_hardening.sql         # RLS audit query, FORCE RLS, tenant policies & indexes
│   ├── stripe/webhook-idempotency.ts         # Node/TS Stripe signature + atomic idempotency handler
│   ├── stripe/StripeWebhookController.php    # Laravel 12/13 Stripe controller + async job dispatch
│   ├── laravel/security-headers-and-throttle.php # Security headers + AI endpoint rate limiters
│   └── docker/docker-compose.hardened.yml    # Non-root read-only container + internal DB network
├── examples/vulnerable-vibe-app/             # Synthetic "before" fixture for live demos & CI tests
├── test/auditor.test.mjs                     # Automated test suite (node:test)
└── CHECKLIST.md                              # Full production-readiness & EOL upgrade checklist
```

---

## Built By

**Mohamed** — Senior Full Stack Engineer (Laravel, Vue/Nuxt, TypeScript, Node.js, PostgreSQL, Supabase, Stripe, Docker).  
Shipped an MVP with Lovable, Bolt, or Cursor and need a fast **Production Security Audit & Hardening Sprint** — or a clean **PHP 8.2→8.4 / Laravel 12→13 upgrade**?  
Portfolio: [moham.es](https://moham.es)
