/**
 * SpecPulse Contract Code & Test Generator (Zero-Dependency ESM)
 * Generates copy-ready curl snippets, typed TypeScript fetch SDK, and node:test contract tests.
 */

import { parseSpec, resolveRef, detectSpecType, normalizeMcpTools } from './parser.mjs';

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete'];

export function generateContracts(input) {
  const spec = parseSpec(input);
  const specType = detectSpecType(spec);

  if (specType === 'mcp') {
    return generateMcpContracts(spec);
  }
  return generateOpenApiContracts(spec);
}

function generateOpenApiContracts(spec) {
  const baseUrl = (spec.servers?.[0]?.url || 'https://api.example.com').replace(/\/+$/, '');
  const title = toPascalCase(spec.info?.title || 'Api') + 'Client';
  const operations = collectOperations(spec);

  const curlBlocks = [
    `# SpecPulse Generated cURL Suite — ${spec.info?.title || 'API'} v${spec.info?.version || '1.0.0'}`,
    `BASE_URL="${baseUrl}"`,
    'TOKEN="${API_TOKEN:-replace-with-jwt}"',
    '',
  ];

  const tsMethods = [];
  const testBlocks = [
    `// SpecPulse Generated Contract Tests — ${spec.info?.title || 'API'}`,
    "import test from 'node:test';",
    "import assert from 'node:assert/strict';",
    '',
    `const BASE_URL = process.env.BASE_URL || '${baseUrl}';`,
    "const API_TOKEN = process.env.API_TOKEN || 'test-token';",
    '',
  ];

  for (const op of operations) {
    const resolvedPath = op.path.replace(/\{([^}]+)\}/g, (_, name) => sampleScalarForName(name, 'string'));
    const queryStr = op.queryParams.length
      ? '?' + op.queryParams.map((q) => `${encodeURIComponent(q.name)}=${encodeURIComponent(String(q.example))}`).join('&')
      : '';
    const bodyJson = op.bodyExample ? JSON.stringify(op.bodyExample, null, 2) : null;

    // cURL
    curlBlocks.push(`# ${op.method.toUpperCase()} ${op.path}${op.summary ? ` — ${op.summary}` : ''}`);
    const curlParts = [`curl -sS -X ${op.method.toUpperCase()} "$BASE_URL${resolvedPath}${queryStr}"`];
    if (op.requiresAuth) curlParts.push(`  -H "Authorization: Bearer $TOKEN"`);
    if (bodyJson) {
      curlParts.push(`  -H "Content-Type: application/json"`);
      curlParts.push(`  -d '${bodyJson.replace(/\n\s*/g, ' ')}'`);
    }
    curlBlocks.push(curlParts.join(' \\\n'), '');

    // TypeScript method
    const fnName = op.operationId || toCamelCase(`${op.method}_${op.path.replace(/[^a-zA-Z0-9]+/g, '_')}`);
    const args = [];
    if (op.pathParams.length) {
      args.push(`params: { ${op.pathParams.map((p) => `${safeIdent(p.name)}: ${tsType(p.schema)}`).join('; ')} }`);
    }
    if (op.queryParams.length) {
      args.push(`query?: { ${op.queryParams.map((q) => `${safeIdent(q.name)}?: ${tsType(q.schema)}`).join('; ')} }`);
    }
    if (op.bodySchema) {
      args.push(`body: Record<string, unknown>`);
    }

    const urlTemplate = op.path.replace(/\{([^}]+)\}/g, (_, n) => `\${encodeURIComponent(String(params.${safeIdent(n)}))}`);
    tsMethods.push(
      `  async ${fnName}(${args.join(', ')}): Promise<unknown> {`,
      op.queryParams.length
        ? `    const qs = query ? '?' + new URLSearchParams(Object.entries(query).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)])).toString() : '';`
        : `    const qs = '';`,
      `    return this.request('${op.method.toUpperCase()}', \`${urlTemplate}\${qs}\`${op.bodySchema ? ', body' : ''});`,
      `  }`,
      ''
    );

    // node:test contract assertion
    const expectedStatuses = Object.keys(op.responses).filter((c) => /^2\d\d$/.test(c)).map(Number);
    const primaryStatus = expectedStatuses[0] || 200;
    testBlocks.push(
      `test('${op.method.toUpperCase()} ${op.path} adheres to contract', async () => {`,
      `  const res = await fetch(\`\${BASE_URL}${resolvedPath}${queryStr}\`, {`,
      `    method: '${op.method.toUpperCase()}',`,
      `    headers: {`,
      op.requiresAuth ? `      Authorization: \`Bearer \${API_TOKEN}\`,` : '',
      bodyJson ? `      'Content-Type': 'application/json',` : '',
      `    },`,
      bodyJson ? `    body: JSON.stringify(${JSON.stringify(op.bodyExample)}),` : '',
      `  });`,
      `  assert.equal(res.status, ${primaryStatus}, \`Expected HTTP ${primaryStatus}, got \${res.status}\`);`,
      op.requiredResponseKeys.length
        ? `  const data = await res.json();\n  for (const key of ${JSON.stringify(op.requiredResponseKeys)}) {\n    assert.ok(key in data, \`Missing required contract key: \${key}\`);\n  }`
        : `  assert.ok(res.headers.get('content-type') !== null);`,
      `});`,
      ''
    );

    if (op.requiresAuth && op.responses['401']) {
      testBlocks.push(
        `test('${op.method.toUpperCase()} ${op.path} rejects unauthenticated requests with 401', async () => {`,
        `  const res = await fetch(\`\${BASE_URL}${resolvedPath}${queryStr}\`, { method: '${op.method.toUpperCase()}' });`,
        `  assert.equal(res.status, 401);`,
        `});`,
        ''
      );
    }
  }

  const tsSdk = [
    `// SpecPulse Generated TypeScript SDK — ${spec.info?.title || 'API'}`,
    `export class ${title} {`,
    `  constructor(private readonly baseUrl: string = '${baseUrl}', private readonly token?: string) {}`,
    '',
    `  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {`,
    `    const headers: Record<string, string> = { Accept: 'application/json' };`,
    `    if (this.token) headers['Authorization'] = \`Bearer \${this.token}\`;`,
    `    if (body !== undefined) headers['Content-Type'] = 'application/json';`,
    `    const res = await fetch(\`\${this.baseUrl.replace(/\\/+$/, '')}\${path}\`, {`,
    `      method,`,
    `      headers,`,
    `      body: body !== undefined ? JSON.stringify(body) : undefined,`,
    `    });`,
    `    if (!res.ok) throw new Error(\`HTTP \${res.status} on \${method} \${path}\`);`,
    `    return res.status === 204 ? (undefined as T) : ((await res.json()) as T);`,
    `  }`,
    '',
    ...tsMethods,
    `}`,
  ].join('\n');

  return {
    specType: 'openapi',
    curl: curlBlocks.join('\n'),
    typescript: tsSdk,
    tests: testBlocks.join('\n'),
  };
}

function generateMcpContracts(spec) {
  const tools = normalizeMcpTools(spec);
  const curlLines = ['# SpecPulse Generated MCP JSON-RPC 2.0 cURL Calls', 'MCP_URL="${MCP_URL:-http://localhost:3000/mcp}"', ''];
  const tsLines = [
    '// SpecPulse Generated Typed MCP Tool Client',
    'export class McpToolClient {',
    '  constructor(private readonly endpoint: string) {}',
    '',
    '  async callTool<T = unknown>(name: string, args: Record<string, unknown>): Promise<T> {',
    '    const res = await fetch(this.endpoint, {',
    "      method: 'POST',",
    "      headers: { 'Content-Type': 'application/json' },",
    "      body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method: 'tools/call', params: { name, arguments: args } }),",
    '    });',
    '    if (!res.ok) throw new Error(`MCP transport error: ${res.status}`);',
    '    return (await res.json()) as T;',
    '  }',
    '',
  ];
  const testLines = [
    '// SpecPulse Generated MCP Schema Contract Tests',
    "import test from 'node:test';",
    "import assert from 'node:assert/strict';",
    '',
    "const MCP_URL = process.env.MCP_URL || 'http://localhost:3000/mcp';",
    '',
  ];

  for (const tool of tools) {
    const exampleArgs = buildExampleFromSchema(spec, tool.inputSchema || {});
    const payload = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool.name, arguments: exampleArgs } };
    curlLines.push(`# Tool: ${tool.name}`);
    curlLines.push(
      `curl -sS -X POST "$MCP_URL" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify(payload)}'`,
      ''
    );

    const fnName = toCamelCase(tool.name);
    const props = tool.inputSchema?.properties || {};
    const required = new Set(tool.inputSchema?.required || []);
    const fields = Object.entries(props).map(
      ([k, v]) => `${safeIdent(k)}${required.has(k) ? '' : '?'}: ${tsType(v)}`
    );
    tsLines.push(`  ${fnName}(args: { ${fields.join('; ')} }) {`);
    tsLines.push(`    return this.callTool('${tool.name}', args);`);
    tsLines.push('  }', '');

    testLines.push(`test('MCP tool ${tool.name} executes valid schema payload', async () => {`);
    testLines.push(`  const res = await fetch(MCP_URL, {`);
    testLines.push(`    method: 'POST',`);
    testLines.push(`    headers: { 'Content-Type': 'application/json' },`);
    testLines.push(`    body: JSON.stringify(${JSON.stringify(payload)}),`);
    testLines.push(`  });`);
    testLines.push(`  assert.equal(res.status, 200);`);
    testLines.push(`});`, '');
  }

  tsLines.push('}');

  return {
    specType: 'mcp',
    curl: curlLines.join('\n'),
    typescript: tsLines.join('\n'),
    tests: testLines.join('\n'),
  };
}

function collectOperations(spec) {
  const ops = [];
  const hasGlobalAuth = Array.isArray(spec.security) && spec.security.some((s) => Object.keys(s).length > 0);

  for (const [path, pathItemRaw] of Object.entries(spec.paths || {})) {
    const pathItem = resolveRef(spec, pathItemRaw) || {};
    const sharedParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];

    for (const method of HTTP_METHODS) {
      const op = pathItem[method];
      if (!op) continue;
      const allParams = [...sharedParams, ...(Array.isArray(op.parameters) ? op.parameters : [])].map((p) =>
        resolveRef(spec, p)
      );
      const pathParams = allParams.filter((p) => p?.in === 'path').map((p) => ({
        name: p.name,
        schema: resolveRef(spec, p.schema || {}),
      }));
      const queryParams = allParams.filter((p) => p?.in === 'query').map((p) => ({
        name: p.name,
        schema: resolveRef(spec, p.schema || {}),
        example: p.example ?? p.schema?.example ?? sampleScalarForSchema(resolveRef(spec, p.schema || {}), p.name),
      }));

      const rb = resolveRef(spec, op.requestBody);
      const bodySchema = resolveRef(spec, rb?.content?.['application/json']?.schema);
      const bodyExample = bodySchema ? buildExampleFromSchema(spec, bodySchema) : null;

      const responses = op.responses || {};
      const okKey = Object.keys(responses).find((k) => /^2\d\d$/.test(k));
      const okSchema = okKey ? resolveRef(spec, resolveRef(spec, responses[okKey])?.content?.['application/json']?.schema) : null;
      const requiredResponseKeys = Array.isArray(okSchema?.required) ? okSchema.required : [];

      const sec = op.security;
      const explicitlyPublic = Array.isArray(sec) && (sec.length === 0 || sec.some((s) => Object.keys(s).length === 0));
      const requiresAuth = !explicitlyPublic && (hasGlobalAuth || (Array.isArray(sec) && sec.length > 0));

      ops.push({
        method,
        path,
        summary: op.summary || '',
        operationId: op.operationId,
        pathParams,
        queryParams,
        bodySchema,
        bodyExample,
        responses,
        requiredResponseKeys,
        requiresAuth,
      });
    }
  }
  return ops;
}

function buildExampleFromSchema(root, rawSchema, depth = 0) {
  if (!rawSchema || depth > 4) return {};
  const s = resolveRef(root, rawSchema);
  if (!s || typeof s !== 'object') return {};
  if (s.example !== undefined) return s.example;
  if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum[0];
  if (s.type === 'array') return [buildExampleFromSchema(root, s.items || { type: 'string' }, depth + 1)];
  if (s.type === 'object' || s.properties) {
    const out = {};
    for (const [k, v] of Object.entries(s.properties || {})) {
      const prop = resolveRef(root, v);
      out[k] = prop?.example !== undefined ? prop.example : sampleScalarForSchema(prop, k, root, depth + 1);
    }
    return out;
  }
  return sampleScalarForSchema(s, 'value', root, depth);
}

function sampleScalarForSchema(s, name = 'value', root = null, depth = 0) {
  if (!s || typeof s !== 'object') return sampleScalarForName(name, 'string');
  if (s.example !== undefined) return s.example;
  if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum[0];
  if (s.type === 'integer' || s.type === 'number') return s.minimum ?? 10;
  if (s.type === 'boolean') return true;
  if (s.type === 'array') return root ? [buildExampleFromSchema(root, s.items || { type: 'string' }, depth + 1)] : ['item'];
  if (s.type === 'object') return root ? buildExampleFromSchema(root, s, depth + 1) : {};
  return sampleScalarForName(name, s.format || 'string');
}

function sampleScalarForName(name, format) {
  if (format === 'uuid' || /id$/i.test(name)) return '550e8400-e29b-41d4-a716-446655440000';
  if (format === 'email' || /email/i.test(name)) return 'dev@example.com';
  if (format === 'uri' || /url|uri|callback/i.test(name)) return 'https://hooks.example.com/events';
  if (/limit|count|size/i.test(name)) return 20;
  return `sample-${name}`;
}

function tsType(s) {
  if (!s || typeof s !== 'object') return 'unknown';
  if (Array.isArray(s.enum) && s.enum.length) return s.enum.map((v) => JSON.stringify(v)).join(' | ');
  if (s.type === 'integer' || s.type === 'number') return 'number';
  if (s.type === 'boolean') return 'boolean';
  if (s.type === 'array') return 'unknown[]';
  if (s.type === 'object') return 'Record<string, unknown>';
  return 'string';
}

function toCamelCase(str) {
  return String(str)
    .replace(/[^a-zA-Z0-9]+(.)/g, (_, c) => c.toUpperCase())
    .replace(/^[A-Z]/, (c) => c.toLowerCase())
    .replace(/[^a-zA-Z0-9_]/g, '');
}

function toPascalCase(str) {
  const c = toCamelCase(str);
  return c.charAt(0).toUpperCase() + c.slice(1);
}

function safeIdent(name) {
  return /^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(name) ? name : `'${name}'`;
}
