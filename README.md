# Vibe-App Security & Hardening Kit

Static security audit CLI (`vibe-audit`), SQL/PHP/TypeScript patch templates, and a practical hardening checklist for AI-generated web apps (Lovable, Bolt, Replit, Cursor) and Laravel/Node.js backends.

Focuses on the issues that show up most often when moving fast from prototype to paying users: Supabase tables without Row Level Security (CVE-2025-48757), secrets prefixed with `VITE_` or `NEXT_PUBLIC_`, Stripe webhooks without signature verification or idempotency, raw SQL interpolation, `APP_DEBUG=true`, and EOL PHP/Laravel versions.

---

## Quickstart (Zero Dependencies, Node.js 20+)

```bash
# Run the CLI against the intentionally vulnerable demo fixture
npm run demo

# Export a Markdown audit report to disk
node bin/vibe-audit.mjs examples/vulnerable-vibe-app --markdown --output audit-report.md

# Scan a real repository in CI (exits 1 if Critical or High issues are found)
node bin/vibe-audit.mjs /path/to/your-app --fail-on-high

# Run the automated test suite (unit + CLI integration tests)
npm test
```

---

## Rules Checked by `vibe-audit`

| Rule ID | Severity | What It Catches | Patch Reference |
| :---: | :---: | :--- | :--- |
| `SUPA-001` | **CRITICAL** | `CREATE TABLE` in `public` schema with no matching `ENABLE ROW LEVEL SECURITY` across migrations | [`patches/supabase/01_rls_hardening.sql`](./patches/supabase/01_rls_hardening.sql) |
| `SUPA-002` | **HIGH** | Wildcard RLS policy (`USING (true)` or `WITH CHECK (true)`) | [`patches/supabase/01_rls_hardening.sql`](./patches/supabase/01_rls_hardening.sql) |
| `SEC-001` | **CRITICAL** | Server secrets exposed via `VITE_`, `NEXT_PUBLIC_`, or `NUXT_PUBLIC_` | [`CHECKLIST.md`](./CHECKLIST.md) |
| `SEC-002` | **CRITICAL** | Hardcoded live Stripe, OpenAI, or Anthropic API keys in source files | [`CHECKLIST.md`](./CHECKLIST.md) |
| `STRIPE-001` | **CRITICAL** | Stripe webhook handler missing raw-body HMAC `constructEvent()` check | [`patches/stripe/webhook-idempotency.ts`](./patches/stripe/webhook-idempotency.ts) / [`StripeWebhookController.php`](./patches/stripe/StripeWebhookController.php) |
| `STRIPE-002` | **HIGH** | Stripe webhook handler missing `event.id` idempotency guard | [`patches/stripe/webhook-idempotency.ts`](./patches/stripe/webhook-idempotency.ts) / [`StripeWebhookController.php`](./patches/stripe/StripeWebhookController.php) |
| `SQL-001` | **HIGH** | Raw SQL string interpolation or concatenation | [`CHECKLIST.md`](./CHECKLIST.md) |
| `CORS-001` | **HIGH** | Wildcard CORS (`*`) combined with `credentials: true` | [`patches/laravel/security-headers-and-throttle.php`](./patches/laravel/security-headers-and-throttle.php) |
| `LARAVEL-001` | **HIGH** | `APP_DEBUG=true` in environment config | [`patches/laravel/security-headers-and-throttle.php`](./patches/laravel/security-headers-and-throttle.php) |
| `LARAVEL-002` | **MEDIUM** | Eloquent `$guarded = []` disabling mass-assignment protection | [`CHECKLIST.md`](./CHECKLIST.md) |
| `EOL-001/002` | **MEDIUM** | End-of-life PHP (`<=8.2`, EOL Dec 2026) or legacy Laravel (`<=11`) | [`CHECKLIST.md`](./CHECKLIST.md) |

---

## Project Layout

```text
vibe-app-security-hardening-kit/
|-- bin/
|   `-- vibe-audit.mjs                        # CLI (--json, --markdown, --output, --fail-on-high)
|-- src/
|   `-- auditor.mjs                           # Two-pass recursive scanner (cross-file SQL RLS check)
|-- patches/
|   |-- supabase/01_rls_hardening.sql         # pg_tables audit query, FORCE RLS, tenant policies, indexes
|   |-- stripe/webhook-idempotency.ts         # Node/TS signature verification + atomic event claim
|   |-- stripe/StripeWebhookController.php    # Laravel 12/13 webhook controller + async job dispatch
|   |-- laravel/security-headers-and-throttle.php # Security headers + AI endpoint rate limiter
|   `-- docker/docker-compose.hardened.yml    # Non-root read-only container + internal DB network
|-- examples/vulnerable-vibe-app/             # Synthetic fixture for demo and automated tests
|-- test/auditor.test.mjs                     # Unit and CLI integration tests
`-- CHECKLIST.md                              # Manual audit and PHP/Laravel upgrade checklist
```

### Scope & Limitations

- `vibe-audit` is a fast static pre-check, not a replacement for manual authorization review or dynamic testing. Always verify live database RLS state using the `pg_tables` query in `patches/supabase/01_rls_hardening.sql` and test tenant isolation with two real user tokens.

---

## Author

Mohamed - [moham.es](https://moham.es)
