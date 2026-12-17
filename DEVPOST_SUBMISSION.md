# Devpost Submission — Syntax Hacks 2026

**Project Name:** SpecPulse  
**Tagline:** Zero-dependency OpenAPI 3.1 & MCP tool schema security linter, breaking-change differ, and contract test generator — 100% browser-executed and CLI-ready.  
**Live Demo (GitHub Pages):** https://alexgootvn4-0605.github.io/specpulse-syntax-hacks-2026/  
**GitHub Repository:** https://github.com/alexgootvn4-0605/specpulse-syntax-hacks-2026  

---

## Inspiration

Modern teams ship REST APIs with OpenAPI 3.1 and AI agent backends with Model Context Protocol (MCP) tool manifests — yet security misconfigurations (SSRF callback URLs, unbounded pagination, mass assignment, exposed PII fields, and unconstrained `shell`/`command` MCP tool arguments) routinely slip into production before a single line of test code runs. Existing linters require heavy Node dependency trees, SaaS uploads, or ignore MCP agent tool schemas entirely.

## What It Does

SpecPulse provides a single, **zero-dependency ESM engine** shared between a dark-mode browser studio and a CI-ready Node CLI:

1. **Security Linter (20 Deterministic Rules)**: Evaluates OpenAPI 3.x specs against OWASP API Security Top 10 (2023) and audits MCP tool manifests for prompt-injection RCE (`command`/`shell`/`eval`), path traversal, agent SSRF, credential leakage, and missing safety `annotations`. Outputs a 0–100 Health Score, A–F grade, JSONPath location, and copy-ready remediation snippet.
2. **Breaking-Change Contract Differ**: Compares v1 vs v2 OpenAPI or MCP contracts to isolate breaking changes (removed endpoints/tools, newly required fields, narrowed enums, tightened auth) from safe additions.
3. **SDK & Contract Test Generator**: Emits a typed TypeScript `fetch` client, runnable `node:test` contract assertions, and `curl` suites straight from the active spec.

## How We Built It

- Pure ES Modules (`engine/parser.mjs`, `engine/linter.mjs`, `engine/differ.mjs`, `engine/codegen.mjs`) with **0 runtime dependencies** (`package.json` has no `dependencies` at all).
- Custom indentation-aware YAML subset parser + JSON pointer (`$ref`) resolver so both JSON and YAML specs run natively in the browser without bundlers.
- Unified Node CLI (`bin/specpulse.mjs`) using `node:fs`, `node:path`, and `node:test` built-ins.

## Challenges We Ran Into

- Designing a browser-safe, zero-dependency YAML subset parser that handles nested OpenAPI mappings, sequence dashes with inline objects, comments, and `$ref` pointers without pulling in external packages.
- Unifying OpenAPI path/schema traversal and MCP `tools[]` / `inputSchema` auditing into one coherent scoring and diffing model.

## Accomplishments That We're Proud Of

- Identical analysis engine running locally in the browser (zero data leaves the user's machine) and in CI/CD via `node bin/specpulse.mjs lint`.
- Full automated `node:test` suite verifying OWASP rules, MCP safety checks, YAML parsing, breaking-change diffs, code generation, and CLI exit codes.

## What's Next for SpecPulse

- SARIF 2.1.0 export for native GitHub Code Scanning PR annotations.
- Automated OpenAPI/MCP autofix patching directly inside the browser IDE.
