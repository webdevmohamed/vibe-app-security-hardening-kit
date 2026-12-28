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

/**
 * Collects all tables with ENABLE ROW LEVEL SECURITY across every .sql file so
 * multi-file Supabase migration folders (e.g. 001_tables.sql + 002_rls.sql)
 * do not trigger false positives.
 */
function collectRlsEnabledTables(sqlFiles) {
  const enabled = new Set();
  const rlsRe = /ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?["`]?([a-zA-Z0-9_]+)["`]?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
  for (const { content } of sqlFiles) {
    let match;
    while ((match = rlsRe.exec(content)) !== null) {
      enabled.add(match[1].toLowerCase());
    }
  }
  return enabled;
}

function scanSqlFile(relPath, content, rlsEnabledTables, projectUsesSupabase, findings) {
  const fileLooksSupabase = projectUsesSupabase || /supabase|auth\.uid\(|CREATE\s+POLICY|\bpublic\./i.test(relPath + '\n' + content);

  if (fileLooksSupabase) {
    const createTableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["`]?([a-zA-Z0-9_]+)["`]?/gi;
    let match;
    while ((match = createTableRe.exec(content)) !== null) {
      const tableName = match[1];
      if (!rlsEnabledTables.has(tableName.toLowerCase())) {
        findings.push({
          ruleId: 'SUPA-001',
          severity: 'CRITICAL',
          file: relPath,
          line: lineNumberAt(content, match.index),
          title: `Supabase table "${tableName}" created without Row Level Security (RLS)`,
          detail: 'Unprotected public tables can be read or modified via the Supabase anon key (CVE-2025-48757 pattern).',
          patchRef: 'patches/supabase/01_rls_hardening.sql',
        });
      }
    }
  }

  let match;
  const permissivePolicyRe = /CREATE\s+POLICY[\s\S]{0,220}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
  while ((match = permissivePolicyRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'SUPA-002',
      severity: 'HIGH',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'Overly permissive Supabase RLS policy using (true)',
      detail: 'Policy grants unrestricted row access across tenants. Scope predicates to auth.uid() or verified org membership.',
      patchRef: 'patches/supabase/01_rls_hardening.sql',
    });
  }
}

function scanSecretsAndEnv(relPath, content, findings) {
  const clientSecretRe = /\b(?:VITE|NEXT_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|STRIPE_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY)[A-Z0-9_]*\b/g;
  let match;
  while ((match = clientSecretRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'SEC-001',
      severity: 'CRITICAL',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: `Secret variable exposed to browser bundle (${match[0]})`,
      detail: 'Variables prefixed with VITE_, NEXT_PUBLIC_, or NUXT_PUBLIC_ are inlined into client JS.',
      patchRef: 'CHECKLIST.md#2-secrets-and-environment-hygiene',
    });
  }

  const secretTokenRe = /\b(?:sk_live_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-proj-[A-Za-z0-9_-]{12,})\b/g;
  while ((match = secretTokenRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'SEC-002',
      severity: 'CRITICAL',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'Hardcoded live API secret key detected in source',
      detail: 'Rotate the leaked credential and load secrets exclusively from server-side environment variables.',
      patchRef: 'CHECKLIST.md#2-secrets-and-environment-hygiene',
    });
  }

  const debugRe = /^\s*APP_DEBUG\s*=\s*true\b/gim;
  while ((match = debugRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'LARAVEL-001',
      severity: 'HIGH',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'APP_DEBUG=true enabled in environment config',
      detail: 'Exposes full stack traces, SQL queries, and server environment variables on unhandled errors.',
      patchRef: 'patches/laravel/security-headers-and-throttle.php',
    });
  }
}

function scanStripeWebhooks(relPath, content, findings) {
  const isWebhookFile =
    /webhook/i.test(relPath) ||
    (/stripe/i.test(content) && /(checkout\.session\.completed|invoice\.paid|payment_intent\.succeeded)/i.test(content));
  if (!isWebhookFile) return;

  const hasSigVerify = /(constructEvent|Webhook::constructEvent|stripe-signature|verifyHeader)/i.test(content);
  if (!hasSigVerify) {
    findings.push({
      ruleId: 'STRIPE-001',
      severity: 'CRITICAL',
      file: relPath,
      line: 1,
      title: 'Stripe webhook handler lacks HMAC signature verification',
      detail: 'Without constructEvent() over the raw request body, anyone can forge paid checkout events.',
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
      detail: 'Stripe retries webhooks on timeouts; without deduplicating event.id, users get double credits or shipments.',
      patchRef: relPath.endsWith('.php') ? 'patches/stripe/StripeWebhookController.php' : 'patches/stripe/webhook-idempotency.ts',
    });
  }
}

function scanCodePatterns(relPath, content, findings) {
  const rawSqlRe = /(?:DB::(?:select|statement|raw)|\.query)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:\+|\.))/gi;
  let match;
  while ((match = rawSqlRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'SQL-001',
      severity: 'HIGH',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'Potential SQL injection via dynamic string interpolation/concatenation',
      detail: 'Use parameterized queries or ORM bindings instead of interpolating variables into SQL strings.',
      patchRef: 'CHECKLIST.md#4-laravel-and-nodejs-hardening',
    });
  }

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

  const guardedEmptyRe = /\$guarded\s*=\s*\[\s*\]/g;
  while ((match = guardedEmptyRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'LARAVEL-002',
      severity: 'MEDIUM',
      file: relPath,
      line: lineNumberAt(content, match.index),
      title: 'Laravel Eloquent model disables mass-assignment protection ($guarded = [])',
      detail: 'Define an explicit $fillable allowlist so requests cannot overwrite sensitive columns like is_admin.',
      patchRef: 'CHECKLIST.md#4-laravel-and-nodejs-hardening',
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
        detail: 'PHP 8.2 security support ends Dec 31, 2026. Plan an upgrade to PHP 8.3 or 8.4.',
        patchRef: 'CHECKLIST.md#5-php-82-to-84-and-laravel-12-to-13-eol-readiness',
      });
    }

    if (laravelReq && /\^?(?:9|10|11)\./.test(laravelReq)) {
      findings.push({
        ruleId: 'EOL-002',
        severity: 'MEDIUM',
        file: relPath,
        line: 1,
        title: `Outdated Laravel version detected (${laravelReq})`,
        detail: 'Plan an upgrade path to Laravel 12/13 (Laravel 12 security support ends Feb 2027).',
        patchRef: 'CHECKLIST.md#5-php-82-to-84-and-laravel-12-to-13-eol-readiness',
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
  const fileEntries = files.map((filePath) => ({
    filePath,
    relPath: path.relative(absTarget, filePath).replace(/\\/g, '/') || path.basename(filePath),
    ext: path.extname(filePath).toLowerCase(),
    content: fs.readFileSync(filePath, 'utf8'),
  }));

  const sqlEntries = fileEntries.filter((e) => e.ext === '.sql');
  const rlsEnabledTables = collectRlsEnabledTables(sqlEntries);
  const projectUsesSupabase = fileEntries.some(
    (e) => /supabase/i.test(e.relPath) || /supabase/i.test(e.content)
  );
  const findings = [];

  for (const { filePath, relPath, ext, content } of fileEntries) {
    scanSecretsAndEnv(relPath, content, findings);

    if (ext === '.sql') {
      scanSqlFile(relPath, content, rlsEnabledTables, projectUsesSupabase, findings);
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
  lines.push('# Security Audit Report');
  lines.push('');
  lines.push(`- **Scanned path:** \`${path.basename(report.target)}\``);
  lines.push(`- **Files analyzed:** ${report.scannedFiles}`);
  lines.push(`- **Summary:** ${report.counts.CRITICAL} Critical | ${report.counts.HIGH} High | ${report.counts.MEDIUM} Medium`);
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
