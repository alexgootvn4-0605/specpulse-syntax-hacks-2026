/**
 * Zero-dependency JSON + YAML subset parser and schema helper for OpenAPI 3.x & MCP manifests.
 */

export function parseSpec(input) {
  if (input && typeof input === 'object') {
    return input;
  }
  if (typeof input !== 'string') {
    throw new Error('Spec input must be a JSON/YAML string or object.');
  }
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('Spec input is empty.');
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid JSON spec: ${err.message}`);
    }
  }

  return parseYaml(trimmed);
}

/**
 * Lightweight indentation-based YAML parser supporting OpenAPI/MCP specs
 * (mappings, sequences, inline flow arrays/objects, scalars, comments, quoted strings).
 */
export function parseYaml(text) {
  const rawLines = text.replace(/\r\n/g, '\n').split('\n');
  const tokens = [];

  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    const stripped = stripYamlComment(line);
    if (!stripped.trim() || stripped.trim() === '---' || stripped.trim() === '...') {
      continue;
    }
    const indent = line.search(/\S/);
    tokens.push({ indent, content: stripped.trim(), lineNo: i + 1 });
  }

  if (tokens.length === 0) {
    throw new Error('Empty YAML document.');
  }

  let index = 0;

  function parseNode(expectedMinIndent) {
    if (index >= tokens.length) return null;
    const tok = tokens[index];
    if (tok.content.startsWith('- ') || tok.content === '-') {
      return parseSequence(tok.indent);
    }
    return parseMapping(expectedMinIndent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (index < tokens.length) {
      const tok = tokens[index];
      if (tok.indent < seqIndent) break;
      if (tok.indent > seqIndent) break;
      if (!(tok.content.startsWith('- ') || tok.content === '-')) break;

      const afterDash = tok.content.slice(1).trim();
      index++;

      if (!afterDash) {
        if (index < tokens.length && tokens[index].indent > seqIndent) {
          arr.push(parseNode(tokens[index].indent));
        } else {
          arr.push(null);
        }
        continue;
      }

      const colonIdx = findUnquotedColon(afterDash);
      if (colonIdx !== -1) {
        const obj = {};
        const key = unquote(afterDash.slice(0, colonIdx).trim());
        const rest = afterDash.slice(colonIdx + 1).trim();
        const itemIndent = tok.indent + 2;

        if (rest) {
          obj[key] = parseScalarOrFlow(rest);
        } else if (index < tokens.length && tokens[index].indent > tok.indent) {
          obj[key] = parseNode(tokens[index].indent);
        } else {
          obj[key] = null;
        }

        while (index < tokens.length && tokens[index].indent >= itemIndent) {
          const nextTok = tokens[index];
          if (nextTok.content.startsWith('- ') || nextTok.content === '-') break;
          const nextColon = findUnquotedColon(nextTok.content);
          if (nextColon === -1) break;
          const k = unquote(nextTok.content.slice(0, nextColon).trim());
          const v = nextTok.content.slice(nextColon + 1).trim();
          index++;
          if (v) {
            obj[k] = parseScalarOrFlow(v);
          } else if (index < tokens.length && tokens[index].indent > nextTok.indent) {
            obj[k] = parseNode(tokens[index].indent);
          } else {
            obj[k] = null;
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseScalarOrFlow(afterDash));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (index < tokens.length) {
      const tok = tokens[index];
      if (tok.indent < mapIndent) break;
      if (tok.content.startsWith('- ') || tok.content === '-') break;

      const colonIdx = findUnquotedColon(tok.content);
      if (colonIdx === -1) {
        index++;
        continue;
      }

      const key = unquote(tok.content.slice(0, colonIdx).trim());
      const rest = tok.content.slice(colonIdx + 1).trim();
      index++;

      if (rest === '|' || rest === '>') {
        const blockLines = [];
        const baseIndent = index < tokens.length ? tokens[index].indent : tok.indent + 2;
        while (index < tokens.length && tokens[index].indent >= baseIndent) {
          blockLines.push(tokens[index].content);
          index++;
        }
        obj[key] = blockLines.join(rest === '|' ? '\n' : ' ');
      } else if (rest) {
        obj[key] = parseScalarOrFlow(rest);
      } else if (index < tokens.length && tokens[index].indent > tok.indent) {
        obj[key] = parseNode(tokens[index].indent);
      } else {
        obj[key] = {};
      }
    }
    return obj;
  }

  return parseNode(tokens[0].indent);
}

function stripYamlComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote && line[i - 1] !== '\\') quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function findUnquotedColon(str) {
  let quote = null;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (quote) {
      if (ch === quote && str[i - 1] !== '\\') quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ':' && (i === str.length - 1 || /\s/.test(str[i + 1]))) {
      return i;
    }
  }
  return -1;
}

function unquote(str) {
  if (
    (str.startsWith('"') && str.endsWith('"')) ||
    (str.startsWith("'") && str.endsWith("'"))
  ) {
    return str.slice(1, -1);
  }
  return str;
}

function parseScalarOrFlow(raw) {
  const s = raw.trim();
  if ((s.startsWith('[') && s.endsWith(']')) || (s.startsWith('{') && s.endsWith('}'))) {
    try {
      const jsonReady = s.replace(/'([^']*)'/g, (_, inner) => `"${inner.replace(/"/g, '\\"')}"`);
      return JSON.parse(jsonReady);
    } catch {
      if (s.startsWith('[') && s.endsWith(']')) {
        const inner = s.slice(1, -1).trim();
        if (!inner) return [];
        return inner.split(',').map((item) => parseScalarOrFlow(item));
      }
    }
  }

  if (s.startsWith('"') && s.endsWith('"')) return s.slice(1, -1).replace(/\\"/g, '"');
  if (s.startsWith("'") && s.endsWith("'")) return s.slice(1, -1).replace(/''/g, "'");
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === 'null' || s === '~') return null;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  return s;
}

/**
 * Resolve internal JSON pointer `$ref` like `#/components/schemas/PaymentRequest`.
 */
export function resolveRef(root, node, seen = new Set()) {
  if (!node || typeof node !== 'object') return node;
  if (typeof node.$ref !== 'string') return node;
  const ref = node.$ref;
  if (!ref.startsWith('#/') || seen.has(ref)) return node;
  seen.add(ref);
  const parts = ref
    .slice(2)
    .split('/')
    .map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur = root;
  for (const part of parts) {
    if (cur && typeof cur === 'object' && Object.prototype.hasOwnProperty.call(cur, part)) {
      cur = cur[part];
    } else {
      return { ...node, __unresolvedRef: ref };
    }
  }
  return resolveRef(root, cur, seen);
}

/**
 * Detect whether a parsed spec is an MCP Tool Manifest or an OpenAPI 3.x document.
 */
export function detectSpecType(spec) {
  if (!spec || typeof spec !== 'object') return 'unknown';
  if (Array.isArray(spec.tools)) return 'mcp';
  if (spec.mcpServers && typeof spec.mcpServers === 'object') return 'mcp';
  if (typeof spec.name === 'string' && spec.inputSchema && typeof spec.inputSchema === 'object') {
    return 'mcp';
  }
  if (spec.openapi || spec.swagger || spec.paths) return 'openapi';
  return 'unknown';
}

export function normalizeMcpTools(spec) {
  if (Array.isArray(spec.tools)) return spec.tools;
  if (typeof spec.name === 'string' && spec.inputSchema) return [spec];
  if (spec.mcpServers && typeof spec.mcpServers === 'object') {
    const out = [];
    for (const [serverName, cfg] of Object.entries(spec.mcpServers)) {
      if (Array.isArray(cfg?.tools)) {
        for (const t of cfg.tools) {
          out.push({ ...t, __server: serverName });
        }
      }
    }
    return out;
  }
  return [];
}
