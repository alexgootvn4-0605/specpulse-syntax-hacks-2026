import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import {
  lintSpec,
  computeHealthScore,
  scoreToGrade,
  formatMarkdownReport,
  RULE_CATALOG,
} from '../engine/linter.mjs';
import { diffSpecs, formatDiffMarkdown } from '../engine/differ.mjs';
import { generateContracts } from '../engine/codegen.mjs';
import { SAMPLES } from '../engine/samples.mjs';
import { parseSpec } from '../engine/parser.mjs';

test('RULE_CATALOG exposes at least 18 deterministic security rules', () => {
  assert.ok(RULE_CATALOG.length >= 18, `Expected >= 18 rules, got ${RULE_CATALOG.length}`);
});

test('lintSpec detects critical OWASP flaws in Fintech v1 sample', () => {
  const res = lintSpec(SAMPLES['fintech-v1'].spec);
  assert.equal(res.specType, 'openapi');
  assert.ok(res.summary.critical >= 3, 'Expected multiple critical findings');
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  for (const expected of ['SP-002', 'SP-004', 'SP-005', 'SP-006', 'SP-007', 'SP-010']) {
    assert.ok(ruleIds.has(expected), `Expected rule ${expected} to trigger`);
  }
  assert.ok(res.healthScore < 60);
});

test('lintSpec gives hardened E-Commerce Orders API high health score and zero criticals', () => {
  const res = lintSpec(SAMPLES['ecommerce-orders'].spec);
  assert.equal(res.summary.critical, 0);
  assert.equal(res.summary.high, 0);
  assert.ok(res.healthScore >= 90, `Expected >= 90, got ${res.healthScore}`);
  assert.equal(res.grade, 'A');
});

test('lintSpec detects MCP prompt-injection RCE, path traversal, SSRF, and missing annotations', () => {
  const res = lintSpec(SAMPLES['mcp-devops'].spec);
  assert.equal(res.specType, 'mcp');
  assert.equal(res.stats.tools, 3);
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  for (const expected of ['SP-016', 'SP-017', 'SP-004', 'SP-006', 'SP-018', 'SP-019']) {
    assert.ok(ruleIds.has(expected), `Expected MCP rule ${expected} to trigger`);
  }
});

test('parseSpec and lintSpec support YAML OpenAPI input without dependencies', () => {
  const yamlSpec = `
openapi: "3.1.0"
info:
  title: Quick YAML API
  version: "1.0.0"
servers:
  - url: http://insecure.example.com
paths:
  /users:
    get:
      summary: List users
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
      responses:
        "200":
          description: OK
`;
  const parsed = parseSpec(yamlSpec);
  assert.equal(parsed.openapi, '3.1.0');
  assert.equal(parsed.servers[0].url, 'http://insecure.example.com');

  const res = lintSpec(yamlSpec);
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('SP-002'));
  assert.ok(ruleIds.has('SP-005'));
});

test('computeHealthScore and scoreToGrade map severity weights accurately', () => {
  assert.equal(computeHealthScore({ critical: 0, high: 0, medium: 0, low: 0 }), 100);
  assert.equal(scoreToGrade(95), 'A');
  assert.equal(scoreToGrade(82), 'B');
  assert.equal(scoreToGrade(72), 'C');
  assert.equal(scoreToGrade(58), 'D');
  assert.equal(scoreToGrade(40), 'F');
});

test('diffSpecs flags breaking changes and non-breaking additions between Fintech v1 and v2', () => {
  const diff = diffSpecs(SAMPLES['fintech-v1'].spec, SAMPLES['fintech-v2'].spec);
  assert.equal(diff.summary.isBreaking, true);
  const codes = new Set(diff.breaking.map((b) => b.code));
  assert.ok(codes.has('DIFF-PATH-REMOVED'), 'Expected removed /v1/payouts/{payoutId} path');
  assert.ok(codes.has('DIFF-FIELD-REQUIRED'), 'Expected idempotencyKey required');
  assert.ok(codes.has('DIFF-ENUM-NARROWED'), 'Expected BTC removal from currency enum');
  assert.ok(codes.has('DIFF-AUTH-TIGHTENED'), 'Expected auth tightening');
  assert.ok(diff.nonBreaking.some((n) => n.code === 'DIFF-PATH-ADDED'));
  assert.ok(formatDiffMarkdown(diff).includes('# SpecPulse Contract Diff'));
});

test('diffSpecs detects MCP tool removals and additions', () => {
  const v1 = {
    name: 'agent',
    tools: [
      { name: 'ping', inputSchema: { type: 'object', properties: { host: { type: 'string' } } } },
      { name: 'legacy_tool', inputSchema: { type: 'object', properties: {} } },
    ],
  };
  const v2 = {
    name: 'agent',
    tools: [
      { name: 'ping', inputSchema: { type: 'object', required: ['host'], properties: { host: { type: 'string' } } } },
      { name: 'health', inputSchema: { type: 'object', properties: {} } },
    ],
  };
  const diff = diffSpecs(v1, v2);
  assert.equal(diff.specType, 'mcp');
  assert.ok(diff.breaking.some((b) => b.code === 'DIFF-MCP-TOOL-REMOVED'));
  assert.ok(diff.breaking.some((b) => b.code === 'DIFF-FIELD-REQUIRED'));
  assert.ok(diff.nonBreaking.some((n) => n.code === 'DIFF-MCP-TOOL-ADDED'));
});

test('generateContracts produces valid TypeScript SDK, node:test assertions, and cURL for OpenAPI and MCP', () => {
  const apiGen = generateContracts(SAMPLES['ecommerce-orders'].spec);
  assert.equal(apiGen.specType, 'openapi');
  assert.ok(apiGen.typescript.includes('export class StorefrontOrdersAPIClient'));
  assert.ok(apiGen.typescript.includes('listOrders('));
  assert.ok(apiGen.tests.includes("import test from 'node:test'"));
  assert.ok(apiGen.curl.includes('curl -sS -X POST'));

  const mcpGen = generateContracts(SAMPLES['mcp-devops'].spec);
  assert.equal(mcpGen.specType, 'mcp');
  assert.ok(mcpGen.typescript.includes('export class McpToolClient'));
  assert.ok(mcpGen.curl.includes('"method":"tools/call"'));

  const md = formatMarkdownReport(lintSpec(SAMPLES['fintech-v1'].spec));
  assert.ok(md.includes('# SpecPulse Security Report'));
});

test('CLI executes lint, --diff, and returns non-zero on critical findings', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'specpulse-cli-'));
  const v1Path = path.join(tmpDir, 'v1.json');
  const v2Path = path.join(tmpDir, 'v2.json');
  const cleanPath = path.join(tmpDir, 'clean.json');

  fs.writeFileSync(v1Path, JSON.stringify(SAMPLES['fintech-v1'].spec));
  fs.writeFileSync(v2Path, JSON.stringify(SAMPLES['fintech-v2'].spec));
  fs.writeFileSync(cleanPath, JSON.stringify(SAMPLES['ecommerce-orders'].spec));

  const cliPath = path.resolve(process.cwd(), 'bin/specpulse.mjs');

  // Clean spec should exit 0
  const cleanOut = execFileSync(process.execPath, [cliPath, 'lint', cleanPath, '--format', 'json'], {
    encoding: 'utf8',
  });
  const parsedClean = JSON.parse(cleanOut);
  assert.equal(parsedClean.summary.critical, 0);

  // Flawed spec + --diff should exit 1
  let exitedNonZero = false;
  try {
    execFileSync(process.execPath, [cliPath, 'lint', v1Path, '--diff', v2Path], { encoding: 'utf8' });
  } catch (err) {
    exitedNonZero = err.status === 1;
    assert.ok(String(err.stdout).includes('BREAKING CHANGES'));
  }
  assert.equal(exitedNonZero, true);
});
