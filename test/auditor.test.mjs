import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditDirectory, formatMarkdownReport } from '../src/auditor.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VULNERABLE_DIR = path.resolve(__dirname, '..', 'examples', 'vulnerable-vibe-app');
const PATCHES_DIR = path.resolve(__dirname, '..', 'patches');

test('detects all expected critical, high, and medium risks in vulnerable vibe-app fixture', () => {
  const report = auditDirectory(VULNERABLE_DIR);
  const rules = new Set(report.findings.map((f) => f.ruleId));

  assert.ok(rules.has('SUPA-001'), 'Should flag table missing RLS');
  assert.ok(rules.has('SUPA-002'), 'Should flag permissive USING (true) policy');
  assert.ok(rules.has('SEC-001'), 'Should flag VITE_SUPABASE_SERVICE_ROLE_KEY');
  assert.ok(rules.has('STRIPE-001'), 'Should flag unverified Stripe webhook');
  assert.ok(rules.has('STRIPE-002'), 'Should flag missing Stripe idempotency');
  assert.ok(rules.has('SQL-001'), 'Should flag interpolated SQL query');
  assert.ok(rules.has('CORS-001'), 'Should flag wildcard CORS + credentials');
  assert.ok(rules.has('LARAVEL-001'), 'Should flag APP_DEBUG=true');
  assert.ok(rules.has('LARAVEL-002'), 'Should flag $guarded = []');
  assert.ok(rules.has('EOL-001'), 'Should flag PHP ^8.2 EOL');
  assert.ok(rules.has('EOL-002'), 'Should flag Laravel ^11.0');
  assert.ok(report.counts.CRITICAL >= 3);
});

test('hardened production patches produce zero findings when scanned', () => {
  const report = auditDirectory(PATCHES_DIR);
  assert.equal(report.totalFindings, 0, `Expected 0 findings in patches/, got: ${JSON.stringify(report.findings)}`);
});

test('detects hardcoded live secret key patterns safely in temp workspace', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-test-'));
  try {
    // Construct synthetic token dynamically so static secret scanners do not false-positive on test code
    const syntheticKey = ['sk', 'live', 'SyntheticTestToken99887766'].join('_');
    fs.writeFileSync(path.join(tmpDir, 'config.js'), `export const key = "${syntheticKey}";\n`, 'utf8');

    const report = auditDirectory(tmpDir);
    assert.ok(report.findings.some((f) => f.ruleId === 'SEC-002'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('generates a clean Markdown audit report for client delivery', () => {
  const report = auditDirectory(VULNERABLE_DIR);
  const md = formatMarkdownReport(report);
  assert.ok(md.includes('# Production Security Audit Report'));
  assert.ok(md.includes('SUPA-001'));
  assert.ok(md.includes('patches/supabase/01_rls_hardening.sql'));
});
