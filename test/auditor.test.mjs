import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { auditDirectory, formatMarkdownReport } from '../src/auditor.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'vibe-audit.mjs');
const VULNERABLE_DIR = path.join(REPO_ROOT, 'examples', 'vulnerable-vibe-app');
const PATCHES_DIR = path.join(REPO_ROOT, 'patches');

test('detects all expected critical, high, and medium risks in vulnerable fixture', () => {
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

test('hardened patch templates produce zero findings when scanned', () => {
  const report = auditDirectory(PATCHES_DIR);
  assert.equal(report.totalFindings, 0, `Expected 0 findings in patches/, got: ${JSON.stringify(report.findings)}`);
});

test('supports multi-file Supabase migrations without false SUPA-001 alerts', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-rls-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, '001_tables.sql'),
      'CREATE TABLE public.projects (id uuid PRIMARY KEY, user_id uuid NOT NULL);\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, '002_rls.sql'),
      'ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "own" ON public.projects FOR SELECT USING (auth.uid() = user_id);\n',
      'utf8'
    );

    const report = auditDirectory(tmpDir);
    assert.equal(report.totalFindings, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('does not false-positive on safe parameterized SQL queries', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-sql-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'safe-repo.js'),
      "export const findUser = (db, id) => db.query('SELECT * FROM users WHERE id = $1', [id]);\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'SafeController.php'),
      "<?php\n$rows = DB::select('SELECT * FROM users WHERE id = ?', [$id]);\n",
      'utf8'
    );

    const report = auditDirectory(tmpDir);
    assert.equal(report.totalFindings, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('detects hardcoded live secret key patterns safely in temp workspace', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-sec-'));
  try {
    const syntheticKey = ['sk', 'live', 'SyntheticTestToken99887766'].join('_');
    fs.writeFileSync(path.join(tmpDir, 'config.js'), `export const key = "${syntheticKey}";\n`, 'utf8');

    const report = auditDirectory(tmpDir);
    assert.ok(report.findings.some((f) => f.ruleId === 'SEC-002'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI supports --json, --markdown --output, and exits 1 with --fail-on-high', () => {
  const jsonOut = execFileSync(process.execPath, [CLI_PATH, VULNERABLE_DIR, '--json'], { encoding: 'utf8' });
  const parsed = JSON.parse(jsonOut);
  assert.ok(parsed.totalFindings >= 10);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-cli-'));
  const mdPath = path.join(tmpDir, 'report.md');
  try {
    execFileSync(process.execPath, [CLI_PATH, VULNERABLE_DIR, '--markdown', '--output', mdPath], { encoding: 'utf8' });
    const md = fs.readFileSync(mdPath, 'utf8');
    assert.ok(md.includes('# Security Audit Report'));
    assert.ok(md.includes('SUPA-001'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  assert.throws(
    () => execFileSync(process.execPath, [CLI_PATH, VULNERABLE_DIR, '--fail-on-high'], { stdio: 'pipe' }),
    (err) => err.status === 1
  );

  // Also test formatter directly
  const report = auditDirectory(VULNERABLE_DIR);
  assert.ok(formatMarkdownReport(report).includes('patches/supabase/01_rls_hardening.sql'));
});
