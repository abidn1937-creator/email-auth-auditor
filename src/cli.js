#!/usr/bin/env node
import { auditDomain, VERSION } from './audit.js';

function printHelp() {
  console.log(`MailAuth Auditor ${VERSION}

Usage:
  email-auth-audit <domain> [options]

Options:
  --selector <name>   DKIM selector to check. Repeat or comma-separate.
  --json              Print the full audit as JSON.
  --min-score <n>     Minimum passing score. Default: 70.
  --help              Show this help.
  --version           Show version.

Examples:
  email-auth-audit example.com
  email-auth-audit example.com --selector google,selector1 --json
  email-auth-audit example.com --min-score 85`);
}

const args = process.argv.slice(2);
let domain = '';
let json = false;
let minScore = 70;
const selectors = [];

for (let index = 0; index < args.length; index += 1) {
  const arg = args[index];
  if (arg === '--help' || arg === '-h') {
    printHelp();
    process.exit(0);
  } else if (arg === '--version' || arg === '-v') {
    console.log(VERSION);
    process.exit(0);
  } else if (arg === '--json') {
    json = true;
  } else if (arg === '--selector') {
    selectors.push(args[++index] || '');
  } else if (arg.startsWith('--selector=')) {
    selectors.push(arg.slice('--selector='.length));
  } else if (arg === '--min-score') {
    minScore = Number(args[++index]);
  } else if (arg.startsWith('--min-score=')) {
    minScore = Number(arg.slice('--min-score='.length));
  } else if (!arg.startsWith('-') && !domain) {
    domain = arg;
  } else {
    console.error(`Unknown argument: ${arg}`);
    process.exit(2);
  }
}

if (!domain || !Number.isFinite(minScore) || minScore < 0 || minScore > 100) {
  printHelp();
  process.exit(2);
}

try {
  const result = await auditDomain(domain, { selectors });
  if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`MailAuth Auditor: ${result.domain}`);
    console.log(`Score: ${result.score}/100 (${result.grade})`);
    console.log(`Critical: ${result.counts.critical}  Warnings: ${result.counts.warning}  Info: ${result.counts.info}  Pass: ${result.counts.pass}`);
    console.log('');
    for (const finding of result.findings) {
      console.log(`[${finding.severity.toUpperCase()}] ${finding.title}`);
      console.log(`  ${finding.detail}`);
      console.log(`  Fix: ${finding.recommendation}`);
      if (finding.record) console.log(`  DNS: ${finding.record.host} ${finding.record.type} ${finding.record.value}`);
    }
  }
  process.exit(result.score >= minScore && result.counts.critical === 0 ? 0 : 1);
} catch (error) {
  console.error(`Audit failed: ${error.message}`);
  process.exit(2);
}
