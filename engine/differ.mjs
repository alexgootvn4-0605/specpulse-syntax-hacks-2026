/**
 * SpecPulse Contract Differ (Zero-Dependency ESM)
 * Compares v1 vs v2 OpenAPI or MCP specs to detect breaking vs non-breaking changes.
 */

import { parseSpec, resolveRef, detectSpecType, normalizeMcpTools } from './parser.mjs';

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head'];

export function diffSpecs(v1Input, v2Input) {
  const v1 = parseSpec(v1Input);
  const v2 = parseSpec(v2Input);
  const t1 = detectSpecType(v1);
  const t2 = detectSpecType(v2);

  const breaking = [];
  const nonBreaking = [];

  function addBreaking(code, path, message) {
    breaking.push({ code, severity: 'breaking', path, message });
  }

  function addNonBreaking(code, path, message) {
    nonBreaking.push({ code, severity: 'non-breaking', path, message });
  }

  if (t1 !== t2) {
    addBreaking('DIFF-TYPE', '$', `Spec type changed from \`${t1}\` to \`${t2}\`.`);
  } else if (t1 === 'openapi') {
    diffOpenApi(v1, v2, addBreaking, addNonBreaking);
  } else if (t1 === 'mcp') {
    diffMcp(v1, v2, addBreaking, addNonBreaking);
  } else {
    addBreaking('DIFF-UNKNOWN', '$', 'Unable to diff unrecognized specification format.');
  }

  return {
    specType: t1,
    v1Version: v1?.info?.version || v1?.version || '1.0.0',
    v2Version: v2?.info?.version || v2?.version || '2.0.0',
    breaking,
    nonBreaking,
    summary: {
      breakingCount: breaking.length,
      nonBreakingCount: nonBreaking.length,
      totalChanges: breaking.length + nonBreaking.length,
      isBreaking: breaking.length > 0,
    },
  };
}

function diffOpenApi(v1, v2, addBreaking, addNonBreaking) {
  const paths1 = v1.paths || {};
  const paths2 = v2.paths || {};

  const v1HasGlobalSec = Array.isArray(v1.security) && v1.security.some((s) => Object.keys(s).length > 0);
  const v2HasGlobalSec = Array.isArray(v2.security) && v2.security.some((s) => Object.keys(s).length > 0);

  for (const [route, item1Raw] of Object.entries(paths1)) {
    const item1 = resolveRef(v1, item1Raw) || {};
    const item2 = resolveRef(v2, paths2[route]);

    if (!item2) {
      addBreaking('DIFF-PATH-REMOVED', `$.paths['${route}']`, `Endpoint path \`${route}\` was removed in v2.`);
      continue;
    }

    for (const method of HTTP_METHODS) {
      const op1 = item1[method];
      const op2 = item2[method];
      if (!op1 && !op2) continue;

      const opLabel = `${method.toUpperCase()} ${route}`;
      const opPath = `$.paths['${route}'].${method}`;

      if (op1 && !op2) {
        addBreaking('DIFF-OP-REMOVED', opPath, `Operation \`${opLabel}\` was removed.`);
        continue;
      }
      if (!op1 && op2) {
        addNonBreaking('DIFF-OP-ADDED', opPath, `New operation \`${opLabel}\` added.`);
        continue;
      }

      // Auth tightening check
      const auth1 = isOpAuthenticated(op1, v1HasGlobalSec);
      const auth2 = isOpAuthenticated(op2, v2HasGlobalSec);
      if (!auth1 && auth2) {
        addBreaking('DIFF-AUTH-TIGHTENED', `${opPath}.security`, `Operation \`${opLabel}\` changed from unauthenticated to requiring authentication.`);
      }

      // Parameters comparison
      const params1 = mapParameters(v1, [...(item1.parameters || []), ...(op1.parameters || [])]);
      const params2 = mapParameters(v2, [...(item2.parameters || []), ...(op2.parameters || [])]);

      for (const [key, p1] of params1.entries()) {
        const p2 = params2.get(key);
        if (!p2) {
          if (p1.required) {
            addBreaking('DIFF-PARAM-REMOVED', `${opPath}.parameters`, `Required parameter \`${p1.name}\` (${p1.in}) was removed.`);
          } else {
            addNonBreaking('DIFF-PARAM-REMOVED', `${opPath}.parameters`, `Optional parameter \`${p1.name}\` (${p1.in}) was removed.`);
          }
          continue;
        }
        if (!p1.required && p2.required) {
          addBreaking('DIFF-PARAM-REQUIRED', `${opPath}.parameters['${p1.name}']`, `Parameter \`${p1.name}\` (${p1.in}) became required.`);
        }
        compareSchemaConstraints(
          v1,
          resolveRef(v1, p1.schema || {}),
          v2,
          resolveRef(v2, p2.schema || {}),
          `${opPath}.parameters['${p1.name}'].schema`,
          'request',
          addBreaking,
          addNonBreaking
        );
      }

      for (const [key, p2] of params2.entries()) {
        if (!params1.has(key)) {
          if (p2.required) {
            addBreaking('DIFF-PARAM-NEW-REQUIRED', `${opPath}.parameters['${p2.name}']`, `New required parameter \`${p2.name}\` (${p2.in}) added to \`${opLabel}\`.`);
          } else {
            addNonBreaking('DIFF-PARAM-ADDED', `${opPath}.parameters['${p2.name}']`, `New optional parameter \`${p2.name}\` (${p2.in}) added.`);
          }
        }
      }

      // Request body schema comparison
      const rb1 = resolveRef(v1, op1.requestBody);
      const rb2 = resolveRef(v2, op2.requestBody);
      if (!rb1 && rb2?.required) {
        addBreaking('DIFF-BODY-NEW-REQUIRED', `${opPath}.requestBody`, `Request body became required on \`${opLabel}\`.`);
      } else if (rb1 && rb2) {
        if (!rb1.required && rb2.required) {
          addBreaking('DIFF-BODY-REQUIRED', `${opPath}.requestBody.required`, `Optional requestBody became required on \`${opLabel}\`.`);
        }
        const s1 = resolveRef(v1, rb1.content?.['application/json']?.schema);
        const s2 = resolveRef(v2, rb2.content?.['application/json']?.schema);
        if (s1 && s2) {
          compareSchemaConstraints(v1, s1, v2, s2, `${opPath}.requestBody`, 'request', addBreaking, addNonBreaking);
        }
      }

      // Responses comparison
      const resp1 = op1.responses || {};
      const resp2 = op2.responses || {};
      for (const code of Object.keys(resp1)) {
        if (!resp2[code] && /^2\d\d$/.test(code)) {
          addBreaking('DIFF-RESP-REMOVED', `${opPath}.responses['${code}']`, `Success response \`${code}\` removed from \`${opLabel}\`.`);
          continue;
        }
        if (resp2[code]) {
          const r1 = resolveRef(v1, resp1[code])?.content?.['application/json']?.schema;
          const r2 = resolveRef(v2, resp2[code])?.content?.['application/json']?.schema;
          if (r1 && r2) {
            compareSchemaConstraints(
              v1,
              resolveRef(v1, r1),
              v2,
              resolveRef(v2, r2),
              `${opPath}.responses['${code}']`,
              'response',
              addBreaking,
              addNonBreaking
            );
          }
        }
      }
      for (const code of Object.keys(resp2)) {
        if (!resp1[code]) {
          addNonBreaking('DIFF-RESP-ADDED', `${opPath}.responses['${code}']`, `Response \`${code}\` added to \`${opLabel}\`.`);
        }
      }
    }
  }

  for (const [route, item2Raw] of Object.entries(paths2)) {
    if (!paths1[route]) {
      const item2 = resolveRef(v2, item2Raw) || {};
      for (const method of HTTP_METHODS) {
        if (item2[method]) {
          addNonBreaking('DIFF-PATH-ADDED', `$.paths['${route}'].${method}`, `New endpoint \`${method.toUpperCase()} ${route}\` added.`);
        }
      }
    }
  }
}

function diffMcp(v1, v2, addBreaking, addNonBreaking) {
  const tools1 = new Map(normalizeMcpTools(v1).map((t) => [t.name, t]));
  const tools2 = new Map(normalizeMcpTools(v2).map((t) => [t.name, t]));

  for (const [name, t1] of tools1.entries()) {
    const t2 = tools2.get(name);
    if (!t2) {
      addBreaking('DIFF-MCP-TOOL-REMOVED', `$.tools['${name}']`, `MCP tool \`${name}\` was removed.`);
      continue;
    }
    compareSchemaConstraints(
      v1,
      t1.inputSchema || {},
      v2,
      t2.inputSchema || {},
      `$.tools['${name}'].inputSchema`,
      'request',
      addBreaking,
      addNonBreaking
    );
  }

  for (const name of tools2.keys()) {
    if (!tools1.has(name)) {
      addNonBreaking('DIFF-MCP-TOOL-ADDED', `$.tools['${name}']`, `New MCP tool \`${name}\` added.`);
    }
  }
}

function isOpAuthenticated(op, hasGlobal) {
  const sec = op.security;
  if (Array.isArray(sec)) {
    if (sec.length === 0) return false;
    return sec.some((s) => Object.keys(s).length > 0);
  }
  return hasGlobal;
}

function mapParameters(root, list) {
  const map = new Map();
  for (const raw of list) {
    const p = resolveRef(root, raw);
    if (p?.name && p?.in) {
      map.set(`${p.in}:${p.name}`, p);
    }
  }
  return map;
}

function compareSchemaConstraints(root1, s1Raw, root2, s2Raw, path, direction, addBreaking, addNonBreaking, depth = 0) {
  if (!s1Raw || !s2Raw || depth > 5) return;
  const s1 = resolveRef(root1, s1Raw);
  const s2 = resolveRef(root2, s2Raw);
  if (!s1 || !s2 || typeof s1 !== 'object' || typeof s2 !== 'object') return;

  if (s1.type && s2.type && s1.type !== s2.type) {
    if (direction === 'request' && s1.type === 'integer' && s2.type === 'number') {
      addNonBreaking('DIFF-TYPE-WIDENED', `${path}.type`, `Request field widened from \`integer\` to \`number\`.`);
    } else {
      addBreaking('DIFF-TYPE-CHANGED', `${path}.type`, `Type changed from \`${s1.type}\` to \`${s2.type}\`.`);
      return;
    }
  }

  // Enum narrowing/widening
  if (Array.isArray(s1.enum) && Array.isArray(s2.enum)) {
    const set2 = new Set(s2.enum);
    const set1 = new Set(s1.enum);
    for (const val of s1.enum) {
      if (!set2.has(val)) {
        const msg = `Enum value \`${JSON.stringify(val)}\` was removed.`;
        if (direction === 'request') addBreaking('DIFF-ENUM-NARROWED', `${path}.enum`, msg);
        else addNonBreaking('DIFF-ENUM-REMOVED', `${path}.enum`, msg);
      }
    }
    for (const val of s2.enum) {
      if (!set1.has(val)) {
        const msg = `Enum value \`${JSON.stringify(val)}\` was added.`;
        if (direction === 'response') addBreaking('DIFF-ENUM-WIDENED-RESP', `${path}.enum`, msg);
        else addNonBreaking('DIFF-ENUM-ADDED', `${path}.enum`, msg);
      }
    }
  }

  // Numeric/string bounds
  if (direction === 'request') {
    if (typeof s1.maxLength === 'number' && typeof s2.maxLength === 'number' && s2.maxLength < s1.maxLength) {
      addBreaking('DIFF-CONSTRAINT-TIGHTENED', `${path}.maxLength`, `\`maxLength\` tightened from ${s1.maxLength} to ${s2.maxLength}.`);
    }
    if (typeof s1.maximum === 'number' && typeof s2.maximum === 'number' && s2.maximum < s1.maximum) {
      addBreaking('DIFF-CONSTRAINT-TIGHTENED', `${path}.maximum`, `\`maximum\` tightened from ${s1.maximum} to ${s2.maximum}.`);
    }
    if (s1.additionalProperties !== false && s2.additionalProperties === false) {
      addBreaking('DIFF-ADDITIONAL-PROPS-FALSE', `${path}.additionalProperties`, '`additionalProperties: false` now rejects previously accepted extra keys.');
    }
  }

  // Object properties & required
  const req1 = new Set(Array.isArray(s1.required) ? s1.required : []);
  const req2 = new Set(Array.isArray(s2.required) ? s2.required : []);
  const props1 = s1.properties || {};
  const props2 = s2.properties || {};

  if (direction === 'request') {
    for (const r of req2) {
      if (!req1.has(r)) {
        addBreaking('DIFF-FIELD-REQUIRED', `${path}.required`, `Request property \`${r}\` became required.`);
      }
    }
  } else {
    for (const pName of Object.keys(props1)) {
      if (!props2[pName]) {
        addBreaking('DIFF-RESP-PROP-REMOVED', `${path}.properties['${pName}']`, `Response property \`${pName}\` was removed.`);
      }
    }
  }

  for (const [pName, p1] of Object.entries(props1)) {
    if (props2[pName]) {
      compareSchemaConstraints(root1, p1, root2, props2[pName], `${path}.properties['${pName}']`, direction, addBreaking, addNonBreaking, depth + 1);
    }
  }

  for (const pName of Object.keys(props2)) {
    if (!props1[pName] && !(direction === 'request' && req2.has(pName))) {
      addNonBreaking('DIFF-PROP-ADDED', `${path}.properties['${pName}']`, `New optional property \`${pName}\` added.`);
    }
  }
}

export function formatDiffMarkdown(diff) {
  const lines = [
    `# SpecPulse Contract Diff (${diff.v1Version} → ${diff.v2Version})`,
    '',
    `- **Spec Type**: \`${diff.specType}\``,
    `- **Breaking Changes**: **${diff.summary.breakingCount}**`,
    `- **Non-Breaking Changes**: **${diff.summary.nonBreakingCount}**`,
    '',
    '## Breaking Changes',
    '',
  ];
  if (diff.breaking.length === 0) {
    lines.push('None detected.');
  } else {
    for (const item of diff.breaking) {
      lines.push(`- **[${item.code}]** \`${item.path}\` — ${item.message}`);
    }
  }
  lines.push('', '## Non-Breaking Changes', '');
  if (diff.nonBreaking.length === 0) {
    lines.push('None detected.');
  } else {
    for (const item of diff.nonBreaking) {
      lines.push(`- **[${item.code}]** \`${item.path}\` — ${item.message}`);
    }
  }
  return lines.join('\n');
}
