import fs from 'node:fs';
import path from 'node:path';

const IGNORED_DIRS = new Set(['node_modules', '.git', 'vendor', 'dist', 'build', '.next', '.nuxt', 'storage']);
const SCANNABLE_EXTS = new Set(['.sql', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.php', '.env', '.json', '.yml', '.yaml']);

function shouldScanFile(filePath) {
  const base = path.basename(filePath);
  if (base.startsWith('.env')) return true;
  if (base === 'composer.json') return true;
  return SCANNABLE_EXTS.has(path.extname(filePath).toLowerCase());
}

function walkFiles(dir, results = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, results);
    } else if (entry.isFile() && shouldScanFile(full)) {
      results.push(full);
    }
  }
  return results;
}

function lineNumberAt(content, index) {
  return content.slice(0, index).split(/\r?\n/).length;
}

function scanSqlFile(relPath, content, findings) {
  const createTableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["`]?([a-zA-Z0-9_]+)["`]?/gi;
  let match;
  while ((match = createTableRe.exec(content)) !== null) {
    const tableName = match[1];
    const rlsRe = new RegExp(`ALTER\\s+TABLE\\s+(?:ONLY\\s+)?(?:public\\.)?["\`]?${tableName}["\`]?\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`, 'i');
    if (!rlsRe.test(content)) {
      findings.push({
        ruleId: 'SUPA-001',
        severity: 'CRITICAL',
        file: relPath,
        line: lineNumberAt(content, match.index),
        title: `Supabase table "${tableName}" created without Row Level Security (RLS)`,
        detail: 'Unprotected public tables are directly readable/writable via the Supabase anon key (CVE-2025-48757 pattern).',
        patchRef: 'patches/supabase/01_rls_hardening.sql',
      });
    }
  }

  const permissivePolicyRe = /CREATE\s+POLICY[\s\S]{0,220}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
  while ((match = permissivePolicyRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'SUPA-002',
      severity: 'HIGH',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'Overly permissive Supabase RLS policy using (true)',
      detail: 'Policy grants unrestricted access across tenant rows. Scope predicates to auth.uid() or verified org membership.',
      patchRef: 'patches/supabase/01_rls_hardening.sql',
    });
  }
}

function scanSecretsAndEnv(relPath, content, findings) {
  // Client-exposed secret env vars (Vite / Next / Nuxt public prefixes)
  const clientSecretRe = /\b(?:VITE|NEXT_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|STRIPE_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY)[A-Z0-9_]*\b/g;
  let match;
  while ((match = clientSecretRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'SEC-001',
      severity: 'CRITICAL',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: `Secret variable exposed to browser bundle (${match[0]})`,
      detail: 'Variables prefixed with VITE_/NEXT_PUBLIC_/NUXT_PUBLIC_ are inlined into client JS and visible to any visitor.',
      patchRef: 'CHECKLIST.md#2-secrets--environment-hygiene',
    });
  }

  // Hardcoded production API keys
  const secretTokenRe = /\b(?:sk_live_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-proj-[A-Za-z0-9_-]{12,})\b/g;
  while ((match = secretTokenRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'SEC-002',
      severity: 'CRITICAL',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'Hardcoded live API secret key detected in source',
      detail: 'Rotate the leaked credential immediately and load secrets exclusively via server-side environment variables.',
      patchRef: 'CHECKLIST.md#2-secrets--environment-hygiene',
    });
  }

  // APP_DEBUG=true
  const debugRe = /^\s*APP_DEBUG\s*=\s*true\b/gim;
  while ((match = debugRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'LARAVEL-001',
      severity: 'HIGH',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'APP_DEBUG=true enabled in environment config',
      detail: 'Exposes full stack traces, SQL queries, and server environment variables on unhandled exceptions.',
      patchRef: 'patches/laravel/security-headers-and-throttle.php',
    });
  }
}

function scanStripeWebhooks(relPath, content, findings) {
  const isWebhookFile = /webhook/i.test(relPath) || (/stripe/i.test(content) && /(checkout\.session\.completed|invoice\.paid|payment_intent\.succeeded)/i.test(content));
  if (!isWebhookFile) return;

  const hasSigVerify = /(constructEvent|Webhook::constructEvent|stripe-signature|verifyHeader)/i.test(content);
  if (!hasSigVerify) {
    findings.push({
      ruleId: 'STRIPE-001',
      severity: 'CRITICAL',
      file: relPath,
      line: 1,
      title: 'Stripe webhook handler lacks HMAC signature verification',
      detail: 'Without constructEvent() verification over the raw request body, attackers can forge paid checkout events.',
      patchRef: relPath.endsWith('.php') ? 'patches/stripe/StripeWebhookController.php' : 'patches/stripe/webhook-idempotency.ts',
    });
  }

  const hasIdempotency = /(stripe_(?:webhook_)?events|stripe_event_id|processed_events|idempotency|event(?:\.|->)id|firstOrCreate|UniqueConstraintViolationException|ON\s+CONFLICT)/i.test(content);
  if (!hasIdempotency) {
    findings.push({
      ruleId: 'STRIPE-002',
      severity: 'HIGH',
      file: relPath,
      line: 1,
      title: 'Stripe webhook handler missing event idempotency guard',
      detail: 'Stripe retries webhooks on timeouts; without deduplicating event.id, users get double credits, emails, or shipments.',
      patchRef: relPath.endsWith('.php') ? 'patches/stripe/StripeWebhookController.php' : 'patches/stripe/webhook-idempotency.ts',
    });
  }
}

function scanCodePatterns(relPath, content, findings) {
  // Raw SQL string interpolation
  const rawSqlRe = /(?:DB::(?:select|statement|raw)|\.query)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:\+|\.))/gi;
  let match;
  while ((match = rawSqlRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'SQL-001',
      severity: 'HIGH',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'Potential SQL injection via dynamic string interpolation/concatenation',
      detail: 'Replace raw string interpolation with parameterized queries or ORM bindings.',
      patchRef: 'CHECKLIST.md#4-laravel--nodejs-hardening',
    });
  }

  // Wildcard CORS + credentials
  const corsWildcardCreds =
    (/origin\s*:\s*['"]\*['"]/.test(content) && /credentials\s*:\s*true/.test(content)) ||
    (/allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]\s*\]/.test(content) && /supports_credentials['"]\s*=>\s*true/.test(content));
  if (corsWildcardCreds) {
    findings.push({
      ruleId: 'CORS-001',
      severity: 'HIGH',
      file: relPath,
      line: 1,
      title: 'Permissive wildcard CORS (*) combined with credentials',
      detail: 'Allowlist explicit trusted origins instead of "*" when cookies or auth headers are enabled.',
      patchRef: 'patches/laravel/security-headers-and-throttle.php',
    });
  }

  // Laravel $guarded = []
  const guardedEmptyRe = /\$guarded\s*=\s*\[\s*\]/g;
  while ((match = guardedEmptyRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'LARAVEL-002',
      severity: 'MEDIUM',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'Laravel Eloquent model disables mass-assignment protection ($guarded = [])',
      detail: 'Define an explicit $fillable allowlist so attackers cannot inject columns like is_admin or role_id.',
      patchRef: 'CHECKLIST.md#4-laravel--nodejs-hardening',
    });
  }
}

function scanComposerJson(relPath, content, findings) {
  try {
    const pkg = JSON.parse(content);
    const phpReq = pkg.require?.php || '';
    const laravelReq = pkg.require?.['laravel/framework'] || '';

    if (phpReq && /8\.[012]\b|7\./.test(phpReq)) {
      findings.push({
        ruleId: 'EOL-001',
        severity: 'MEDIUM',
        file: relPath,
        line: 1,
        title: `End-of-Life PHP constraint detected (${phpReq})`,
        detail: 'PHP 8.2 security support ends Dec 31, 2026. Upgrade to PHP 8.3/8.4 to stay patched.',
        patchRef: 'CHECKLIST.md#5-php-82-84--laravel-12-13-eol-readiness',
      });
    }

    if (laravelReq && /\^?(?:9|10|11)\./.test(laravelReq)) {
      findings.push({
        ruleId: 'EOL-002',
        severity: 'MEDIUM',
        file: relPath,
        line: 1,
        title: `Outdated Laravel version detected (${laravelReq})`,
        detail: 'Plan a zero-downtime upgrade path to Laravel 12/13 (Laravel 12 security support ends Feb 2027).',
        patchRef: 'CHECKLIST.md#5-php-82-84--laravel-12-13-eol-readiness',
      });
    }
  } catch {
    // Ignore malformed JSON
  }
}

export function auditDirectory(targetDir) {
  const absTarget = path.resolve(targetDir);
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${absTarget}`);
  }

  const files = fs.statSync(absTarget).isDirectory() ? walkFiles(absTarget) : [absTarget];
  const findings = [];

  for (const filePath of files) {
    const relPath = path.relative(absTarget, filePath).replace(/\\/g, '/') || path.basename(filePath);
    const content = fs.readFileSync(filePath, 'utf8');
    const ext = path.extname(filePath).toLowerCase();

    scanSecretsAndEnv(relPath, content, findings);

    if (ext === '.sql') {
      scanSqlFile(relPath, content, findings);
    } else if (path.basename(filePath) === 'composer.json') {
      scanComposerJson(relPath, content, findings);
    } else if (['.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.php'].includes(ext)) {
      scanStripeWebhooks(relPath, content, findings);
      scanCodePatterns(relPath, content, findings);
    }
  }

  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity] || a.file.localeCompare(b.file));

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) counts[f.severity]++;

  return {
    target: absTarget,
    scannedFiles: files.length,
    counts,
    totalFindings: findings.length,
    findings,
  };
}

export function formatMarkdownReport(report) {
  const lines = [];
  lines.push('# Production Security Audit Report');
  lines.push('');
  lines.push(`- **Scanned path:** \`${path.basename(report.target)}\``);
  lines.push(`- **Files analyzed:** ${report.scannedFiles}`);
  lines.push(`- **Summary:** ${report.counts.CRITICAL} Critical · ${report.counts.HIGH} High · ${report.counts.MEDIUM} Medium`);
  lines.push('');
  if (report.findings.length === 0) {
    lines.push('No automated high-risk patterns detected. Proceed with manual authorization and load testing.');
    return lines.join('\n');
  }
  lines.push('| Severity | Rule | Location | Finding | Recommended Patch |');
  lines.push('| :---: | :---: | :--- | :--- | :--- |');
  for (const f of report.findings) {
    lines.push(`| **${f.severity}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.title} | \`${f.patchRef}\` |`);
  }
  lines.push('');
  return lines.join('\n');
}
