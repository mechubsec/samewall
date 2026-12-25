// Inline everything into one offline index.html with a hash-pinned Content-Security-Policy.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';
import { pathToFileURL } from 'node:url';

const read = (name) => readFileSync(new URL(name, import.meta.url), 'utf8');
const IMPORT = /^import\s+(\{[^}]*\}|\*\s+as\s+[\w$]+)\s+from\s+'(\.[^']+)';?/gm;
const EXPORT = /^export\s+((?:async\s+)?function\*?|const|let|class)\s+([\w$]+)/gm;

// Each module gets its own function scope, so two files may use the same private name.
function bundle(entry, overrides) {
  const parts = [];
  const exportsOf = new Map(); // null while the module is still being read
  const variable = (path) => `__${path.replace(/\W/g, '_')}`;
  const visit = (path) => {
    if (exportsOf.has(path)) {
      if (!exportsOf.get(path)) throw new Error(`import cycle at ${path}`);
      return;
    }
    exportsOf.set(path, null);
    const exported = [];
    const code = (overrides[path] ?? read(`src/${path}`))
      .replace(IMPORT, (_, names, from) => {
        const dependency = posix.join(posix.dirname(path), from);
        visit(dependency);
        if (names.startsWith('*')) return `const ${names.split(/\s+/).at(-1)} = ${variable(dependency)};`;
        for (const name of names.slice(1, -1).split(',').map((each) => each.trim().split(/\s+/)[0]).filter(Boolean)) {
          if (!exportsOf.get(dependency).includes(name)) throw new Error(`${path}: ${dependency} does not export ${name}`);
        }
        return `const ${names.replace(/([\w$]+)\s+as\s+([\w$]+)/g, '$1: $2')} = ${variable(dependency)};`;
      })
      .replace(EXPORT, (_, kind, name) => {
        exported.push(name);
        return `${kind} ${name}`;
      });
    if (/^(import|export)\b/m.test(code)) throw new Error(`${path}: an import or export form that build.mjs cannot inline`);
    exportsOf.set(path, exported);
    parts.push(`const ${variable(path)} = (() => {\n${code}\nreturn { ${exported.join(', ')} };\n})();`);
  };
  visit(entry);
  return `'use strict';\n${parts.join('\n')}\n`;
}

/**
 * Return the text of index.html built from src/.
 * overrides: path under src/ -> source text used in place of the file (for tests and previews).
 */
export function build(overrides = {}) {
  const script = `\n${bundle('ui.js', overrides)}`;
  if (/<\/script|<!--/i.test(script)) throw new Error('the script contains text that would end or confuse the script element');
  // The engine is kept as a JSON string with every "<" escaped, so a reader that parses XML or HTML cannot end the element.
  const engine = JSON.stringify(bundle('worker.js', overrides)).replaceAll('<', '\\u003c');
  const hash = createHash('sha256').update(script).digest('base64');
  const policy = `default-src 'none'; script-src 'sha256-${hash}'; worker-src blob:; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'`;
  const mark = (name) => `data:image/svg+xml;base64,${Buffer.from(read(name)).toString('base64')}`;
  // Function replacers: the inserted text must not be read as $-patterns.
  return read('src/page.html')
    .replace('__CSP__', () => policy)
    .replaceAll('__MARK_DARK__', () => mark('mechub-mark.svg'))
    .replaceAll('__MARK_LIGHT__', () => mark('mechub-mark-light.svg'))
    .replace('/*__ENGINE__*/', () => engine)
    .replace('/*__SCRIPT__*/', () => script);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) writeFileSync(new URL('index.html', import.meta.url), build());
