#!/usr/bin/env node
/**
 * SpecPulse Zero-Dependency CLI
 * Usage:
 *   node bin/specpulse.mjs lint <file> [--diff <v2>] [--format text|json|md] [--fail-on critical|high|medium|low|none]
 *   node bin/specpulse.mjs diff <v1> <v2> [--format text|json|md]
 *   node bin/specpulse.mjs gen <file> [--target curl|ts|test]
 */

import fs from 'node:fs';
import path from 'node:path';
import { lintSpec, formatMarkdownReport, formatJsonReport } from '../engine/linter.mjs';
import { diffSpecs, formatDiffMarkdown } from '../engine/differ.mjs';
import { generateContracts } from '../engine/codegen.mjs';

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];

function printHelp() {
  console.log(`SpecPulse — Zero-Dependency OpenAPI 3.1 & MCP Security Linter

Commands:
  lint <file> [--diff <v2>] [--format text|json|md] [--fail-on critical|high|medium|low|none]
  diff <v1> <v2> [--format text|json|md]
  gen <file> [--target curl|ts|test]

Examples:
  node bin/specpulse.mjs lint api-v1.json
  node bin/specpulse.mjs lint api-v1.json --diff api-v2.json
  node bin/specpulse.mjs gen api-v1.json --target ts
`);
}

function parseFlags(args) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else if (a === '-h') {
      flags.help = true;
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function readSpecFile(filePath) {
  const resolved = path.resolve(process.cwd(), filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`File not found: ${resolved}`);
  }
  return fs.readFileSync(resolved, 'utf8');
}

function shouldFail(summary, threshold) {
  if (!threshold || threshold === 'none') return false;
  const idx = SEVERITY_ORDER.indexOf(threshold);
  if (idx === -1) return summary.critical > 0;
  for (let i = 0; i <= idx; i++) {
    if (summary[SEVERITY_ORDER[i]] > 0) return true;
  }
  return false;
}

function printLintText(result) {
  console.log(`SpecPulse Security Audit — ${result.title} (v${result.version}) [${result.specType}]`);
  console.log(`Health Score: ${result.healthScore}/100 (Grade ${result.grade})`);
  console.log(
    `Summary: ${result.summary.total} findings (${result.summary.critical} critical, ${result.summary.high} high, ${result.summary.medium} medium, ${result.summary.low} low)`
  );
  console.log('');
  for (const f of result.findings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.ruleId} ${f.title}`);
    console.log(`  Path: ${f.path}`);
    console.log(`  Issue: ${f.message}`);
    console.log(`  Fix: ${f.remediation}`);
  }
}

function printDiffText(diff) {
  console.log(`SpecPulse Contract Diff (${diff.v1Version} -> ${diff.v2Version}) [${diff.specType}]`);
  console.log(`Breaking: ${diff.summary.breakingCount} | Non-Breaking: ${diff.summary.nonBreakingCount}`);
  if (diff.breaking.length > 0) {
    console.log('\nBREAKING CHANGES:');
    for (const b of diff.breaking) {
      console.log(`  [BREAKING] ${b.code} ${b.path} — ${b.message}`);
    }
  }
  if (diff.nonBreaking.length > 0) {
    console.log('\nNON-BREAKING CHANGES:');
    for (const nb of diff.nonBreaking) {
      console.log(`  [ADDITION] ${nb.code} ${nb.path} — ${nb.message}`);
    }
  }
}

function main() {
  const { positional, flags } = parseFlags(process.argv.slice(2));
  const cmd = positional[0];

  if (!cmd || flags.help) {
    printHelp();
    process.exit(0);
  }

  try {
    if (cmd === 'lint') {
      const target = positional[1];
      if (!target) {
        console.error('Error: missing <file> argument.');
        process.exit(2);
      }
      const raw1 = readSpecFile(target);
      const lintResult = lintSpec(raw1);
      const diffTarget = typeof flags.diff === 'string' ? flags.diff : null;
      const diffResult = diffTarget ? diffSpecs(raw1, readSpecFile(diffTarget)) : null;
      const fmt = flags.format || 'text';

      if (fmt === 'json') {
        console.log(diffResult ? JSON.stringify({ lint: lintResult, diff: diffResult }, null, 2) : formatJsonReport(lintResult));
      } else if (fmt === 'md') {
        console.log(formatMarkdownReport(lintResult));
        if (diffResult) console.log('\n' + formatDiffMarkdown(diffResult));
      } else {
        printLintText(lintResult);
        if (diffResult) {
          console.log('\n----------------------------------------');
          printDiffText(diffResult);
        }
      }

      const failOn = typeof flags['fail-on'] === 'string' ? flags['fail-on'] : 'critical';
      const failedByLint = shouldFail(lintResult.summary, failOn);
      const failedByDiff = Boolean(diffResult?.summary?.isBreaking);
      process.exit(failedByLint || failedByDiff ? 1 : 0);
    }

    if (cmd === 'diff') {
      const f1 = positional[1];
      const f2 = positional[2];
      if (!f1 || !f2) {
        console.error('Error: diff requires <v1> and <v2> file paths.');
        process.exit(2);
      }
      const diff = diffSpecs(readSpecFile(f1), readSpecFile(f2));
      const fmt = flags.format || 'text';
      if (fmt === 'json') console.log(JSON.stringify(diff, null, 2));
      else if (fmt === 'md') console.log(formatDiffMarkdown(diff));
      else printDiffText(diff);

      process.exit(diff.summary.isBreaking && !flags['no-fail'] ? 1 : 0);
    }

    if (cmd === 'gen') {
      const target = positional[1];
      if (!target) {
        console.error('Error: gen requires <file>.');
        process.exit(2);
      }
      const out = generateContracts(readSpecFile(target));
      const kind = flags.target || 'ts';
      if (kind === 'curl') console.log(out.curl);
      else if (kind === 'test') console.log(out.tests);
      else console.log(out.typescript);
      process.exit(0);
    }

    console.error(`Unknown command: ${cmd}`);
    printHelp();
    process.exit(2);
  } catch (err) {
    console.error(`SpecPulse Error: ${err.message}`);
    process.exit(2);
  }
}

main();
