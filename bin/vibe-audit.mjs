#!/usr/bin/env node
import { auditDirectory, formatMarkdownReport } from '../src/auditor.mjs';

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const target = args.find((a) => !a.startsWith('--')) || '.';

try {
  const report = auditDirectory(target);

  if (flags.has('--json')) {
    console.log(JSON.stringify(report, null, 2));
  } else if (flags.has('--markdown')) {
    console.log(formatMarkdownReport(report));
  } else {
    console.log('\n=== Vibe-App Security & Production Hardening Audit ===');
    console.log(`Target        : ${report.target}`);
    console.log(`Files scanned : ${report.scannedFiles}`);
    console.log(`Findings      : ${report.counts.CRITICAL} CRITICAL · ${report.counts.HIGH} HIGH · ${report.counts.MEDIUM} MEDIUM\n`);

    if (report.findings.length === 0) {
      console.log('PASS — No high-risk patterns detected.\n');
    } else {
      for (const f of report.findings) {
        console.log(`[${f.severity}] ${f.ruleId} — ${f.title}`);
        console.log(`  Location : ${f.file}:${f.line}`);
        console.log(`  Impact   : ${f.detail}`);
        console.log(`  Fix ref  : ${f.patchRef}\n`);
      }
    }
  }

  if (flags.has('--fail-on-high') && (report.counts.CRITICAL > 0 || report.counts.HIGH > 0)) {
    process.exitCode = 1;
  }
} catch (err) {
  console.error(`Audit error: ${err.message}`);
  process.exitCode = 2;
}
