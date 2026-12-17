/**
 * SpecPulse Security & Quality Linter (Zero-Dependency ESM)
 * 20 deterministic rules covering OWASP API Security Top 10 (2023) & MCP Tool Schema Safety.
 */

import { parseSpec, resolveRef, detectSpecType, normalizeMcpTools } from './parser.mjs';

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'trace'];
const WRITE_METHODS = new Set(['post', 'put', 'patch', 'delete']);

const SSRF_FIELD_RE = /(url|uri|callback|webhook|redirect|endpoint|target|dest|destination|proxy|fetch|link|avatar|image_url|return_url)/i;
const SECRET_FIELD_RE = /(password|passwd|secret|token|apikey|api_key|privatekey|private_key|access_token|refresh_token|client_secret|ssn|social_security|credit_card|card_number|cvv|cvc|pin)/i;
const PAGINATION_PARAM_RE = /^(limit|page_?size|per_?page|count|top|take|max_?results|offset|size)$/i;
const DANGEROUS_MCP_INPUT_RE = /(command|cmd|shell|exec|eval|script|code|sql|query|bash|sh|powershell|expression|args)/i;
const PATH_MCP_INPUT_RE = /(path|file|filepath|file_path|dir|directory|folder|dest|destination|source)/i;

const SEVERITY_WEIGHTS = {
  critical: 18,
  high: 10,
  medium: 5,
  low: 2,
};

export const RULE_CATALOG = [
  { id: 'SP-001', severity: 'critical', category: 'OWASP API2:2023', title: 'Missing Authentication / Security Schemes' },
  { id: 'SP-002', severity: 'critical', category: 'OWASP API8:2023', title: 'Insecure Non-HTTPS Server Transport' },
  { id: 'SP-003', severity: 'high', category: 'OWASP API8:2023', title: 'Wildcard Server Host or CORS Origin' },
  { id: 'SP-004', severity: 'critical', category: 'OWASP API7:2023', title: 'SSRF-Prone URL / Callback Field Without Allowlist' },
  { id: 'SP-005', severity: 'high', category: 'OWASP API4:2023', title: 'Unbounded Pagination or Array Payload' },
  { id: 'SP-006', severity: 'critical', category: 'OWASP API3:2023', title: 'Exposed Secret, Credential, or PII Field' },
  { id: 'SP-007', severity: 'high', category: 'OWASP API3:2023', title: 'Mass Assignment Risk (Missing additionalProperties: false)' },
  { id: 'SP-008', severity: 'medium', category: 'OWASP API2:2023', title: 'Missing 401/403 Auth Error Responses' },
  { id: 'SP-009', severity: 'medium', category: 'OWASP API4:2023', title: 'Missing 429 Rate-Limit Response Contract' },
  { id: 'SP-010', severity: 'high', category: 'OWASP API2:2023', title: 'Weak Auth Scheme (Basic or Query API Key)' },
  { id: 'SP-011', severity: 'high', category: 'OWASP API1:2023', title: 'BOLA Risk on Object ID Path Parameter' },
  { id: 'SP-012', severity: 'medium', category: 'OWASP API8:2023', title: 'Unconstrained String Input on Write Operation' },
  { id: 'SP-013', severity: 'low', category: 'Contract Quality', title: 'Missing Operation or Schema Description / Example' },
  { id: 'SP-014', severity: 'medium', category: 'OWASP API9:2023', title: 'Improper API Inventory Metadata' },
  { id: 'SP-015', severity: 'high', category: 'OWASP API4:2023', title: 'Unrestricted Binary / File Upload Payload' },
  { id: 'SP-016', severity: 'critical', category: 'MCP-SEC-01', title: 'Unconstrained MCP Command / Shell / SQL Tool Input' },
  { id: 'SP-017', severity: 'high', category: 'MCP-SEC-02', title: 'Unvalidated MCP Filesystem Path Input (Traversal Risk)' },
  { id: 'SP-018', severity: 'high', category: 'MCP-SEC-03', title: 'Missing MCP Tool Safety Annotations' },
  { id: 'SP-019', severity: 'medium', category: 'MCP-SEC-04', title: 'MCP Tool Schema Allows Arbitrary Extra Properties' },
  { id: 'SP-020', severity: 'medium', category: 'Contract Quality', title: 'Broken Internal $ref or Missing Root Metadata' },
];

export function lintSpec(input) {
  const spec = parseSpec(input);
  const specType = detectSpecType(spec);
  const findings = [];
  let endpointCount = 0;
  let toolCount = 0;

  function addFinding(ruleId, path, message, remediation, snippet) {
    const meta = RULE_CATALOG.find((r) => r.id === ruleId);
    findings.push({
      id: `${ruleId}#${findings.length + 1}`,
      ruleId,
      title: meta.title,
      severity: meta.severity,
      category: meta.category,
      path,
      message,
      remediation,
      snippet,
    });
  }

  if (specType === 'unknown') {
    addFinding(
      'SP-020',
      '$',
      'Document is neither a recognized OpenAPI 3.x specification nor an MCP tool manifest.',
      'Add `openapi: "3.1.0"` with `info` and `paths`, or an MCP `tools` array.',
      '{\n  "openapi": "3.1.0",\n  "info": { "title": "API", "version": "1.0.0" },\n  "paths": {}\n}'
    );
  }

  if (specType === 'openapi') {
    lintOpenApi(spec, addFinding, (count) => {
      endpointCount = count;
    });
  } else if (specType === 'mcp') {
    lintMcp(spec, addFinding, (count) => {
      toolCount = count;
    });
  }

  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    total: findings.length,
  };
  for (const f of findings) {
    summary[f.severity] += 1;
  }

  const healthScore = computeHealthScore(summary);
  const grade = scoreToGrade(healthScore);

  return {
    specType,
    title: spec?.info?.title || spec?.name || 'Untitled Spec',
    version: spec?.info?.version || spec?.version || '0.0.0',
    healthScore,
    grade,
    summary,
    stats: {
      endpoints: endpointCount,
      tools: toolCount,
      rulesEvaluated: RULE_CATALOG.length,
    },
    findings,
  };
}

function lintOpenApi(spec, addFinding, setEndpointCount) {
  const versionStr = String(spec.openapi || spec.swagger || '');
  if (!versionStr) {
    addFinding(
      'SP-020',
      '$.openapi',
      'Missing root `openapi` version field.',
      'Declare `openapi: "3.1.0"` at the document root.',
      '"openapi": "3.1.0"'
    );
  }

  // SP-014: API inventory metadata
  if (!spec.info?.version || !spec.info?.contact) {
    addFinding(
      'SP-014',
      '$.info',
      'Missing `info.version` or `info.contact` ownership metadata (OWASP API9).',
      'Include `version` and `contact` (`name`/`email`) so security teams can trace API ownership.',
      '"info": {\n  "title": "Service API",\n  "version": "1.0.0",\n  "contact": { "name": "API Security", "email": "security@example.com" }\n}'
    );
  }

  // SP-002 & SP-003: Servers transport and wildcards
  const servers = Array.isArray(spec.servers) ? spec.servers : [];
  if (servers.length === 0) {
    addFinding(
      'SP-002',
      '$.servers',
      'No `servers` array defined; transport TLS cannot be verified.',
      'Explicitly pin production `https://` server URLs.',
      '"servers": [{ "url": "https://api.example.com/v1" }]'
    );
  } else {
    servers.forEach((srv, idx) => {
      const url = String(srv?.url || '');
      const isLocal = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?/i.test(url);
      if (url.startsWith('http://') && !isLocal) {
        addFinding(
          'SP-002',
          `$.servers[${idx}].url`,
          `Server URL "${url}" uses unencrypted HTTP transport.`,
          'Enforce HTTPS (`https://`) to protect bearer tokens and payloads in transit.',
          `"url": "${url.replace(/^http:\/\//i, 'https://')}"`
        );
      }
      if (url.includes('*') || (srv?.variables && Object.values(srv.variables).some((v) => !Array.isArray(v?.enum) || v.enum.length === 0))) {
        addFinding(
          'SP-003',
          `$.servers[${idx}]`,
          `Server URL "${url}" contains wildcard or unpinned server variables without an enum allowlist.`,
          'Restrict `servers[].variables` with explicit `enum` values.',
          '"variables": { "env": { "default": "prod", "enum": ["prod", "staging"] } }'
        );
      }
    });
  }

  // SP-001 & SP-010: Security schemes & auth checks
  const schemes = spec.components?.securitySchemes || spec.securityDefinitions || {};
  const schemeEntries = Object.entries(schemes);
  const hasGlobalSecurity = Array.isArray(spec.security) && spec.security.length > 0 && spec.security.some((s) => Object.keys(s).length > 0);

  if (schemeEntries.length === 0) {
    addFinding(
      'SP-001',
      '$.components.securitySchemes',
      'No `securitySchemes` defined in components; API authentication cannot be enforced.',
      'Define Bearer JWT or OAuth2 in `components.securitySchemes` and apply globally.',
      '"components": {\n  "securitySchemes": {\n    "bearerAuth": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT" }\n  }\n}'
    );
  }

  for (const [schemeName, schemeRaw] of schemeEntries) {
    const scheme = resolveRef(spec, schemeRaw);
    if (scheme?.type === 'http' && String(scheme.scheme || '').toLowerCase() === 'basic') {
      addFinding(
        'SP-010',
        `$.components.securitySchemes.${schemeName}`,
        `Security scheme "${schemeName}" uses legacy HTTP Basic authentication.`,
        'Migrate to short-lived OAuth2 / OIDC Bearer JWT tokens.',
        `"${schemeName}": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT" }`
      );
    }
    if (scheme?.type === 'apiKey' && scheme.in === 'query') {
      addFinding(
        'SP-010',
        `$.components.securitySchemes.${schemeName}`,
        `API key "${schemeName}" is passed via query string (\`in: query\`), leaking credentials in access logs and Referer headers.`,
        'Move the API key to `in: header` (e.g., `X-API-Key` or `Authorization`).',
        `"${schemeName}": { "type": "apiKey", "in": "header", "name": "X-API-Key" }`
      );
    }
  }

  // SP-020: Validate internal $refs in components/paths
  checkBrokenRefs(spec, spec, '$', addFinding);

  const paths = spec.paths && typeof spec.paths === 'object' ? spec.paths : {};
  let opCount = 0;

  for (const [routePath, pathItemRaw] of Object.entries(paths)) {
    const pathItem = resolveRef(spec, pathItemRaw);
    if (!pathItem || typeof pathItem !== 'object') continue;
    const pathParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];

    for (const method of HTTP_METHODS) {
      const op = pathItem[method];
      if (!op || typeof op !== 'object') continue;
      opCount += 1;
      const opPath = `$.paths['${routePath}'].${method}`;
      const isWrite = WRITE_METHODS.has(method);

      // SP-001: Effective operation security
      const opSecurity = op.security;
      const explicitlyPublic = Array.isArray(opSecurity) && (opSecurity.length === 0 || opSecurity.some((s) => Object.keys(s).length === 0));
      const hasOpSecurity = Array.isArray(opSecurity) && opSecurity.some((s) => Object.keys(s).length > 0);
      const effectiveAuth = !explicitlyPublic && (hasOpSecurity || hasGlobalSecurity);

      if (!effectiveAuth) {
        addFinding(
          'SP-001',
          `${opPath}.security`,
          `Endpoint \`${method.toUpperCase()} ${routePath}\` has no active authentication requirement.`,
          'Require a defined `securityScheme` on this operation unless it is intentionally public (e.g. `/health`).',
          '"security": [{ "bearerAuth": [] }]'
        );
      }

      // SP-013: Operation description
      if (!op.description && !op.summary) {
        addFinding(
          'SP-013',
          opPath,
          `Operation \`${method.toUpperCase()} ${routePath}\` lacks a \`summary\` or \`description\`.`,
          'Document purpose, authorization scope, and side effects.',
          '"summary": "Create payment transfer",\n"description": "Initiates an idempotent payout transfer."'
        );
      }

      // SP-014: Deprecated operation without description
      if (op.deprecated === true && !String(op.description || '').toLowerCase().includes('sunset') && !String(op.description || '').toLowerCase().includes('deprecat')) {
        addFinding(
          'SP-014',
          `${opPath}.deprecated`,
          `Deprecated operation \`${method.toUpperCase()} ${routePath}\` lacks sunset date or migration guidance.`,
          'Add sunset date and replacement endpoint in `description`.',
          '"description": "Deprecated: sunset 2027-06-01. Migrate to POST /v2/payouts."'
        );
      }

      // Parameters audit
      const allParams = [...pathParams, ...(Array.isArray(op.parameters) ? op.parameters : [])];
      const hasPathIdParam = /\{[^}]*id[^}]*\}/i.test(routePath);

      allParams.forEach((rawParam, pIdx) => {
        const param = resolveRef(spec, rawParam);
        if (!param || typeof param !== 'object') return;
        const pJsonPath = `${opPath}.parameters[${pIdx}]`;
        const pSchema = resolveRef(spec, param.schema || {});
        const pName = String(param.name || '');

        // SP-006: Secret/PII in query or path
        if ((param.in === 'query' || param.in === 'path') && SECRET_FIELD_RE.test(pName)) {
          addFinding(
            'SP-006',
            pJsonPath,
            `Sensitive parameter "${pName}" is transmitted in \`${param.in}\`, exposing secrets in URLs, proxies, and browser history.`,
            'Transmit credentials via `Authorization` header or encrypted POST body.',
            '"in": "header",\n"name": "Authorization"'
          );
        }

        // SP-004: SSRF in query param
        if (param.in === 'query' && SSRF_FIELD_RE.test(pName) && !pSchema?.pattern) {
          addFinding(
            'SP-004',
            pJsonPath,
            `Query parameter "${pName}" accepts a URL/callback without domain allowlist \`pattern\`.`,
            'Enforce `format: "uri"` and a strict `pattern` matching allowed HTTPS hosts.',
            '"schema": { "type": "string", "format": "uri", "pattern": "^https://([a-z0-9-]+\\\\.)?trusted-domain\\\\.com/" }'
          );
        }

        // SP-005: Unbounded pagination
        if (param.in === 'query' && PAGINATION_PARAM_RE.test(pName) && pSchema?.maximum === undefined) {
          addFinding(
            'SP-005',
            pJsonPath,
            `Pagination parameter "${pName}" has no \`maximum\` bound, enabling resource-exhaustion DoS (OWASP API4).`,
            'Set `minimum: 1` and `maximum: 100` (or service cap) on pagination parameters.',
            '"schema": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 }'
          );
        }

        // SP-011: BOLA on object ID path params
        if (param.in === 'path' && /id$/i.test(pName) && !pSchema?.format && !pSchema?.pattern) {
          addFinding(
            'SP-011',
            pJsonPath,
            `Object identifier path parameter "{${pName}}" lacks \`format\` (e.g. \`uuid\`) or \`pattern\` validation.`,
            'Constrain object IDs (`format: "uuid"` or strict regex) and enforce server-side ownership checks.',
            '"schema": { "type": "string", "format": "uuid" }'
          );
        }
      });

      // Request body audit
      if (op.requestBody) {
        const reqBody = resolveRef(spec, op.requestBody);
        const content = reqBody?.content || {};
        for (const [mediaType, mediaObj] of Object.entries(content)) {
          const schema = resolveRef(spec, mediaObj?.schema);
          const mediaPath = `${opPath}.requestBody.content['${mediaType}'].schema`;

          if (mediaType.includes('multipart/form-data') || schema?.format === 'binary') {
            if (!mediaObj?.encoding && schema?.maxLength === undefined) {
              addFinding(
                'SP-015',
                mediaPath,
                `File upload endpoint \`${method.toUpperCase()} ${routePath}\` (${mediaType}) lacks MIME allowlist or size constraint.`,
                'Declare `encoding` `contentType` allowlist and document `maxLength` byte bounds.',
                '"encoding": { "file": { "contentType": "image/png, image/jpeg, application/pdf" } }'
              );
            }
          }

          if (schema && typeof schema === 'object') {
            inspectSchemaNode(spec, schema, mediaPath, { isRequest: true, isWrite }, addFinding);
          }
        }
      }

      // Responses audit
      const responses = op.responses || {};
      const responseCodes = Object.keys(responses);

      if (effectiveAuth && !responseCodes.includes('401') && !responseCodes.includes('403')) {
        addFinding(
          'SP-008',
          `${opPath}.responses`,
          `Authenticated endpoint \`${method.toUpperCase()} ${routePath}\` does not document \`401\` or \`403\` error responses.`,
          'Document `401 Unauthorized` and `403 Forbidden` responses for contract completeness.',
          '"401": { "description": "Missing or invalid authentication token" }'
        );
      }

      if ((isWrite || method === 'get') && !responseCodes.includes('429')) {
        addFinding(
          'SP-009',
          `${opPath}.responses`,
          `Endpoint \`${method.toUpperCase()} ${routePath}\` does not define a \`429 Too Many Requests\` rate-limit response.`,
          'Add a `429` response with `Retry-After` header contract (OWASP API4).',
          '"429": { "description": "Rate limit exceeded", "headers": { "Retry-After": { "schema": { "type": "integer" } } } }'
        );
      }

      if (hasPathIdParam && !responseCodes.includes('403') && !responseCodes.includes('404')) {
        addFinding(
          'SP-011',
          `${opPath}.responses`,
          `Object-level route \`${method.toUpperCase()} ${routePath}\` lacks \`403\`/\`404\` authorization responses for BOLA protection (OWASP API1).`,
          'Document `403` and `404` responses and enforce tenant/object ownership verification.',
          '"403": { "description": "Forbidden — caller does not own resource" }'
        );
      }

      // Check response headers (CORS wildcard) & response schemas (secret leaks, unbounded arrays)
      for (const [statusCode, respRaw] of Object.entries(responses)) {
        const resp = resolveRef(spec, respRaw);
        if (!resp || typeof resp !== 'object') continue;
        const headers = resp.headers || {};
        for (const [hName, hRaw] of Object.entries(headers)) {
          const hObj = resolveRef(spec, hRaw);
          if (hName.toLowerCase() === 'access-control-allow-origin' && (hObj?.schema?.default === '*' || hObj?.example === '*')) {
            addFinding(
              'SP-003',
              `${opPath}.responses['${statusCode}'].headers['${hName}']`,
              'Response sets wildcard `Access-Control-Allow-Origin: *`.',
              'Restrict CORS origin to explicit trusted origins, especially on authenticated endpoints.',
              '"schema": { "type": "string", "enum": ["https://app.example.com"] }'
            );
          }
        }
        const respContent = resp.content || {};
        for (const [mediaType, mediaObj] of Object.entries(respContent)) {
          const schema = resolveRef(spec, mediaObj?.schema);
          if (schema && typeof schema === 'object') {
            inspectSchemaNode(
              spec,
              schema,
              `${opPath}.responses['${statusCode}'].content['${mediaType}'].schema`,
              { isRequest: false, isWrite: false },
              addFinding
            );
          }
        }
      }
    }
  }

  setEndpointCount(opCount);
}

function inspectSchemaNode(root, rawSchema, jsonPath, ctx, addFinding, depth = 0, visited = new Set()) {
  if (!rawSchema || typeof rawSchema !== 'object' || depth > 6) return;
  const schema = resolveRef(root, rawSchema);
  if (!schema || typeof schema !== 'object' || visited.has(schema)) return;
  visited.add(schema);

  if (schema.type === 'array') {
    if (schema.maxItems === undefined) {
      addFinding(
        'SP-005',
        `${jsonPath}.maxItems`,
        'Array schema has no `maxItems` cap, risking memory exhaustion on oversized payloads.',
        'Add a reasonable `maxItems` bound (e.g., `maxItems: 100`).',
        '"maxItems": 100'
      );
    }
    if (schema.items) {
      inspectSchemaNode(root, schema.items, `${jsonPath}.items`, ctx, addFinding, depth + 1, visited);
    }
    return;
  }

  if (schema.type === 'object' || schema.properties) {
    if (ctx.isRequest && ctx.isWrite && schema.additionalProperties !== false && schema.properties) {
      addFinding(
        'SP-007',
        `${jsonPath}.additionalProperties`,
        'Write request object omits `additionalProperties: false`, risking mass assignment / over-posting (OWASP API3).',
        'Set `additionalProperties: false` to reject unexpected fields like `role` or `isAdmin`.',
        '"additionalProperties": false'
      );
    }

    const props = schema.properties || {};
    for (const [propName, propRaw] of Object.entries(props)) {
      const prop = resolveRef(root, propRaw);
      const propPath = `${jsonPath}.properties['${propName}']`;
      if (!prop || typeof prop !== 'object') continue;

      // SP-006: Secret/PII exposed in response or unmasked
      if (!ctx.isRequest && SECRET_FIELD_RE.test(propName) && prop.writeOnly !== true) {
        addFinding(
          'SP-006',
          propPath,
          `Response schema exposes sensitive field "${propName}" without \`writeOnly: true\` or redaction (OWASP API3).`,
          'Remove secret/PII fields from response payloads or mark input-only fields `writeOnly: true`.',
          `"${propName}": { "type": "string", "writeOnly": true }`
        );
      }

      // SP-004: SSRF in request body URL/callback field
      if (ctx.isRequest && SSRF_FIELD_RE.test(propName) && (!prop.pattern || prop.format !== 'uri')) {
        addFinding(
          'SP-004',
          propPath,
          `Request field "${propName}" accepts URL/callback targets without strict \`format: "uri"\` + allowlist \`pattern\` (OWASP API7 SSRF).`,
          'Enforce `format: "uri"` and an HTTPS domain allowlist `pattern`, and block RFC1918/link-local IPs server-side.',
          `"${propName}": { "type": "string", "format": "uri", "pattern": "^https://hooks\\\\.partner\\\\.com/", "maxLength": 512 }`
        );
      }

      // SP-012: Unconstrained string in write request
      if (
        ctx.isRequest &&
        ctx.isWrite &&
        prop.type === 'string' &&
        prop.maxLength === undefined &&
        !Array.isArray(prop.enum) &&
        !prop.format &&
        !prop.pattern
      ) {
        addFinding(
          'SP-012',
          propPath,
          `Write field "${propName}" is an unconstrained string (no \`maxLength\`, \`pattern\`, \`format\`, or \`enum\`).`,
          'Add `maxLength` and format/pattern constraints to prevent oversized payloads and injection.',
          `"${propName}": { "type": "string", "minLength": 1, "maxLength": 256 }`
        );
      }

      // SP-013: Missing description/example on top-level request properties
      if (depth === 0 && !prop.description && prop.example === undefined) {
        addFinding(
          'SP-013',
          propPath,
          `Property "${propName}" lacks \`description\` and \`example\`.`,
          'Add `description` and `example` to improve SDK generation and contract clarity.',
          `"${propName}": { "type": "${prop.type || 'string'}", "description": "Field description", "example": "sample" }`
        );
      }

      inspectSchemaNode(root, prop, propPath, ctx, addFinding, depth + 1, visited);
    }
  }
}

function lintMcp(spec, addFinding, setToolCount) {
  const tools = normalizeMcpTools(spec);
  setToolCount(tools.length);

  if (tools.length === 0) {
    addFinding(
      'SP-020',
      '$.tools',
      'MCP manifest contains no tool definitions.',
      'Add at least one tool object with `name`, `description`, and `inputSchema`.',
      '"tools": [{ "name": "get_status", "description": "Checks service health", "inputSchema": { "type": "object", "additionalProperties": false, "properties": {} } }]'
    );
    return;
  }

  tools.forEach((tool, idx) => {
    const tName = tool?.name || `tool_${idx}`;
    const basePath = `$.tools[${idx}] (${tName})`;
    const schema = tool?.inputSchema || {};
    const props = schema.properties || {};

    if (!tool.description) {
      addFinding(
        'SP-013',
        `${basePath}.description`,
        `MCP tool "${tName}" is missing a \`description\`, degrading LLM tool-selection safety.`,
        'Provide a clear description stating scope, side effects, and preconditions.',
        '"description": "Read-only lookup of deployment status by ID."'
      );
    }

    // SP-018: Missing MCP annotations
    const ann = tool.annotations;
    if (!ann || (ann.readOnlyHint === undefined && ann.destructiveHint === undefined)) {
      addFinding(
        'SP-018',
        `${basePath}.annotations`,
        `MCP tool "${tName}" lacks safety \`annotations\` (\`readOnlyHint\`, \`destructiveHint\`, \`openWorldHint\`).`,
        'Declare explicit MCP `annotations` so host clients know whether to prompt for human confirmation.',
        '"annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }'
      );
    }

    // SP-019: additionalProperties: false on inputSchema
    if (schema.additionalProperties !== false) {
      addFinding(
        'SP-019',
        `${basePath}.inputSchema.additionalProperties`,
        `MCP tool "${tName}" allows arbitrary extra arguments (\`additionalProperties\` not \`false\`).`,
        'Set `additionalProperties: false` on `inputSchema` to block injected parameters.',
        '"additionalProperties": false'
      );
    }

    for (const [argName, argSchema] of Object.entries(props)) {
      const argPath = `${basePath}.inputSchema.properties['${argName}']`;
      const hasConstraint = Boolean(argSchema?.enum || argSchema?.pattern || argSchema?.const);

      // SP-016: Dangerous command/shell/eval/sql inputs
      if (DANGEROUS_MCP_INPUT_RE.test(argName) && !hasConstraint) {
        addFinding(
          'SP-016',
          argPath,
          `MCP tool "${tName}" exposes unconstrained "${argName}" input — prompt injection can escalate directly to RCE or SQL injection.`,
          'Replace free-form command/query strings with an `enum` of safe subcommands or parameterized structured fields.',
          `"${argName}": { "type": "string", "enum": ["status", "logs", "restart-safe"], "maxLength": 32 }`
        );
      }

      // SP-017: Filesystem path traversal
      if (PATH_MCP_INPUT_RE.test(argName) && !argSchema?.pattern && !argSchema?.enum) {
        addFinding(
          'SP-017',
          argPath,
          `MCP tool "${tName}" accepts filesystem path "${argName}" without traversal-blocking \`pattern\`.`,
          'Constrain paths with a regex forbidding `..` and leading `/` (e.g., `^[a-zA-Z0-9_./-]+$` with server-side `realpath` jail).',
          `"${argName}": { "type": "string", "pattern": "^(?!.*\\\\.\\\\.)[a-zA-Z0-9_./-]+$", "maxLength": 256 }`
        );
      }

      // SP-004: SSRF in MCP tools
      if (SSRF_FIELD_RE.test(argName) && (!argSchema?.pattern || argSchema?.format !== 'uri')) {
        addFinding(
          'SP-004',
          argPath,
          `MCP tool "${tName}" accepts URL "${argName}" without HTTPS allowlist \`pattern\`, enabling agent-driven SSRF to cloud metadata (169.254.169.254).`,
          'Require `format: "uri"` and an explicit HTTPS domain allowlist `pattern`.',
          `"${argName}": { "type": "string", "format": "uri", "pattern": "^https://api\\\\.github\\\\.com/", "maxLength": 512 }`
        );
      }

      // SP-006: Secret input in MCP tool args
      if (SECRET_FIELD_RE.test(argName)) {
        addFinding(
          'SP-006',
          argPath,
          `MCP tool "${tName}" expects secret parameter "${argName}" in LLM tool arguments, exposing credentials in prompt transcripts.`,
          'Inject credentials server-side via environment/vault inside the MCP server instead of passing them through the model.',
          '// Remove secret argument from inputSchema; read process.env.SERVICE_TOKEN inside the MCP server.'
        );
      }

      // SP-005: Unbounded pagination/limit in MCP tool
      if (PAGINATION_PARAM_RE.test(argName) && argSchema?.maximum === undefined) {
        addFinding(
          'SP-005',
          argPath,
          `MCP tool "${tName}" pagination argument "${argName}" has no \`maximum\` limit.`,
          'Cap `maximum` to prevent context-window and API flooding.',
          `"${argName}": { "type": "integer", "minimum": 1, "maximum": 50 }`
        );
      }
    }
  });
}

function checkBrokenRefs(root, node, path, addFinding, seen = new Set()) {
  if (!node || typeof node !== 'object' || seen.has(node)) return;
  seen.add(node);

  if (typeof node.$ref === 'string' && node.$ref.startsWith('#/')) {
    const resolved = resolveRef(root, node);
    if (resolved && resolved.__unresolvedRef) {
      addFinding(
        'SP-020',
        path,
        `Unresolvable internal JSON reference \`${node.$ref}\`.`,
        'Create the referenced component or fix the `$ref` JSON pointer path.',
        '"$ref": "#/components/schemas/ExistingModel"'
      );
    }
  }

  if (Array.isArray(node)) {
    node.forEach((item, i) => checkBrokenRefs(root, item, `${path}[${i}]`, addFinding, seen));
  } else {
    for (const [k, v] of Object.entries(node)) {
      if (k !== '$ref' && v && typeof v === 'object') {
        checkBrokenRefs(root, v, `${path}.${k}`, addFinding, seen);
      }
    }
  }
}

export function computeHealthScore(summary) {
  const penalty =
    Math.min(54, summary.critical * SEVERITY_WEIGHTS.critical) +
    Math.min(30, summary.high * SEVERITY_WEIGHTS.high) +
    Math.min(18, summary.medium * SEVERITY_WEIGHTS.medium) +
    Math.min(8, summary.low * SEVERITY_WEIGHTS.low);
  return Math.max(0, Math.min(100, 100 - penalty));
}

export function scoreToGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

export function formatMarkdownReport(result) {
  const lines = [
    `# SpecPulse Security Report — ${result.title} (v${result.version})`,
    '',
    `- **Spec Type**: \`${result.specType}\``,
    `- **Health Score**: **${result.healthScore}/100** (Grade **${result.grade}**)`,
    `- **Findings**: ${result.summary.total} total (${result.summary.critical} critical, ${result.summary.high} high, ${result.summary.medium} medium, ${result.summary.low} low)`,
    '',
    '## Findings',
    '',
  ];

  if (result.findings.length === 0) {
    lines.push('No issues detected across all evaluated rules.');
  } else {
    for (const f of result.findings) {
      lines.push(`### [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}`);
      lines.push(`- **Category**: ${f.category}`);
      lines.push(`- **Location**: \`${f.path}\``);
      lines.push(`- **Issue**: ${f.message}`);
      lines.push(`- **Remediation**: ${f.remediation}`);
      lines.push('');
      lines.push('```json');
      lines.push(f.snippet);
      lines.push('```');
      lines.push('');
    }
  }

  return lines.join('\n');
}

export function formatJsonReport(result) {
  return JSON.stringify(result, null, 2);
}
