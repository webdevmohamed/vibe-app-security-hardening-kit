#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditDirectory, formatMarkdownReport } from '../src/auditor.mjs';

const args = process.argv.slice(2);
let target = '.';
let outputPath = '';
let asJson = false;
let asMarkdown = false;
let failOnHigh = false;

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === '--json') asJson = true;
  else if (arg === '--markdown') asMarkdown = true;
  else if (arg === '--fail-on-high') failOnHigh = true;
  else if (arg === '--output' && args[i + 1]) {
    outputPath = args[++i];
  } else if (!arg.startsWith('--')) {
    target = arg;
  }
}

try {
  const report = auditDirectory(target);
  let rendered = '';

  if (asJson) {
    rendered = JSON.stringify(report, null, 2);
  } else if (asMarkdown) {
    rendered = formatMarkdownReport(report);
  } else {
    const out = [];
    out.push('');
    out.push('=== Vibe-App Security & Hardening Audit ===');
    out.push(`Target        : ${report.target}`);
    out.push(`Files scanned : ${report.scannedFiles}`);
    out.push(`Findings      : ${report.counts.CRITICAL} CRITICAL | ${report.counts.HIGH} HIGH | ${report.counts.MEDIUM} MEDIUM`);
    out.push('');

    if (report.findings.length === 0) {
      out.push('PASS: No high-risk patterns detected.');
      out.push('');
    } else {
      for (const f of report.findings) {
        out.push(`[${f.severity}] ${f.ruleId}: ${f.title}`);
        out.push(`  Location : ${f.file}:${f.line}`);
        out.push(`  Impact   : ${f.detail}`);
        out.push(`  Fix ref  : ${f.patchRef}`);
        out.push('');
      }
    }
    rendered = out.join('\n');
  }

  if (outputPath) {
    const absOut = path.resolve(outputPath);
    fs.writeFileSync(absOut, rendered, 'utf8');
    console.log(`Audit report written to ${absOut}`);
  } else {
    console.log(rendered);
  }

  if (failOnHigh && (report.counts.CRITICAL > 0 || report.counts.HIGH > 0)) {
    process.exitCode = 1;
  }
} catch (err) {
  console.error(`Audit error: ${err.message}`);
  process.exitCode = 2;
}
