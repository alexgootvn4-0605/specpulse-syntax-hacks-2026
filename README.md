# SpecPulse

**Zero-Dependency OpenAPI 3.1 & MCP Tool Schema Security Linter, Breaking-Change Differ & Contract Test Generator**

Live Studio: https://alexgootvn4-0605.github.io/specpulse-syntax-hacks-2026/

SpecPulse runs 100% client-side in the browser and identically in Node.js (`>=18`) with **zero external runtime dependencies** — pure ESM modules shared between the interactive web IDE and CI/CD CLI.

## Features

- **20 Deterministic Security & Contract Rules (`engine/linter.mjs`)**:
  - **OWASP API Security Top 10 (2023)**: Missing authentication/securitySchemes (`API2`), non-HTTPS `http://` server transport & wildcard CORS (`API8`), SSRF-prone URL/callback fields (`API7`), unbounded pagination & array payloads (`API4`), exposed secret/PII fields & missing `additionalProperties: false` mass-assignment protection (`API3`), object-level ID BOLA checks (`API1`), missing `401`/`403`/`429` error contracts, and API inventory metadata (`API9`).
  - **MCP Tool Manifest Security (`MCP-SEC-01`..`04`)**: Detects prompt-injection RCE/SQLi sinks (`command`, `shell`, `exec`, `eval`, `sql`), filesystem path-traversal inputs without regex constraints, SSRF URL arguments, credentials passed through LLM tool arguments, missing safety `annotations` (`readOnlyHint`/`destructiveHint`), and unconstrained `inputSchema` objects.
  - **Health Score (0–100) + Grade (`A`–`F`)**, JSONPath pinpointing, concrete remediation snippets, and one-click JSON/Markdown export.
- **Contract Breaking-Change Differ (`engine/differ.mjs`)**:
  - Compares `v1` vs `v2` OpenAPI specs or MCP manifests for removed operations/tools, newly required request fields, narrowed enums, tightened bounds/auth, and non-breaking additions.
- **SDK & Contract Test Generator (`engine/codegen.mjs`)**:
  - Generates copy-ready `curl` requests, typed TypeScript `fetch` SDK clients, and runnable `node:test` contract assertions.
- **Zero-Dependency YAML + JSON Parser (`engine/parser.mjs`)**:
  - Parses both JSON and YAML OpenAPI/MCP specs directly in the browser or CLI without `js-yaml`.

## Quick Start (CLI)

```bash
# Audit an OpenAPI or MCP spec (exits 1 on critical findings)
node bin/specpulse.mjs lint path/to/openapi.json

# Audit + check breaking changes against v2
node bin/specpulse.mjs lint api-v1.json --diff api-v2.json

# Output Markdown or JSON report
node bin/specpulse.mjs lint api-v1.json --format md

# Generate TypeScript fetch client, node:test suite, or cURL commands
node bin/specpulse.mjs gen api-v2.json --target ts
node bin/specpulse.mjs gen api-v2.json --target test
node bin/specpulse.mjs gen api-v2.json --target curl
```

## Run Tests

```bash
npm test
```

## Project Structure

```text
specpulse-syntax-hacks-2026/
├── bin/specpulse.mjs         # Zero-dependency Node CLI
├── engine/
│   ├── parser.mjs            # JSON + YAML subset parser & $ref resolver
│   ├── linter.mjs            # 20 OWASP API & MCP security rules + scoring
│   ├── differ.mjs            # v1 -> v2 breaking-change analyzer
│   ├── codegen.mjs           # cURL, TypeScript fetch SDK & node:test generator
│   └── samples.mjs           # Fintech v1/v2, MCP DevOps, E-Commerce Orders samples
├── tests/specpulse.test.mjs  # Node native test suite
├── index.html                # Static web IDE studio
├── styles.css                # Dark IDE styling
└── app.js                    # Browser controller
```

## License

MIT — see [LICENSE](./LICENSE).
