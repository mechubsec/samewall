import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import vm from 'node:vm';
import { build } from '../build.mjs';
import { compareFirewalls } from '../src/compare.js';
import { EXAMPLE_LEFT, EXAMPLE_RIGHT } from '../src/example.js';
import { readConfig } from '../src/readers/index.js';
import { partsOf } from './page-parts.mjs';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const page = read('index.html');

const { markup, engineBlock, main } = partsOf(page);
const engineOf = (html) => JSON.parse(partsOf(html).engineBlock);

test('index.html is what build.mjs makes from src/', () => {
  assert.ok(page === build(), 'index.html is stale: run node build.mjs');
});

test('the policy allows exactly the pinned script, blob workers, inline styles and data images', () => {
  const hash = createHash('sha256').update(main).digest('base64');
  const policy = /http-equiv="Content-Security-Policy" content="([^"]*)"/.exec(page)[1];
  assert.equal(policy, `default-src 'none'; script-src 'sha256-${hash}'; worker-src blob:; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'`);
});

test('nothing loads from the network and nothing is stored', () => {
  assert.doesNotMatch(markup, /\b(src|href|srcset|action)\s*=\s*["'](?!data:)/);
  assert.doesNotMatch(markup, /url\(|@import/);
  assert.doesNotMatch(main + engineOf(page), /localStorage|sessionStorage|indexedDB|document\.cookie|fetch\(|XMLHttpRequest|sendBeacon|WebSocket|importScripts|EventSource/);
});

test('a script element of any other form is found', () => {
  for (const extra of ['<script>1</script>', '<SCRIPT src=x></SCRIPT>', '<script src="x"></script >', '</script\t\n bar>']) {
    assert.throws(() => partsOf(page.replace('</body>', `${extra}</body>`)), /another script element/, extra);
  }
});

test('the engine block cannot end its element, and its code loads and listens', () => {
  assert.doesNotMatch(engineBlock, /</);
  const self = {};
  vm.runInNewContext(engineOf(page), { self });
  assert.equal(typeof self.onmessage, 'function');
});

test('the build gives each module its own scope and refuses what it cannot inline', () => {
  const worker = "import { one } from './a.js';\nimport { two as other } from './b.js';\nself.result = one + other;";
  const modules = { 'worker.js': worker, 'a.js': 'const hidden = 1;\nexport const one = hidden;', 'b.js': 'const hidden = 2;\nexport const two = hidden;' };
  const self = {};
  vm.runInNewContext(engineOf(build(modules)), { self });
  assert.equal(self.result, 3);
  assert.throws(() => build({ ...modules, 'b.js': 'export const unrelated = 2;' }), /does not export two/);
  assert.throws(() => build({ ...modules, 'b.js': 'const two = 2;\nexport { two };' }), /cannot inline/);
});

test('config text has no way into the DOM as markup', () => {
  for (const name of readdirSync(new URL('../src/', import.meta.url), { recursive: true }).filter((each) => /\.(js|html)$/.test(each))) {
    assert.doesNotMatch(read(`src/${name}`), /\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|new DOMParser|\beval\(|new Function/, name);
  }
});

test('the example reads cleanly and differs in exactly the two planted faults', () => {
  const [left, right] = [EXAMPLE_LEFT, EXAMPLE_RIGHT].map((text) => readConfig(text));
  for (const firewall of [left, right]) {
    assert.deepEqual(firewall.notUnderstood, []);
    assert.deepEqual([...firewall.stages.flatMap((stage) => stage.rules), ...firewall.dnat, ...firewall.snat].flatMap((rule) => rule.unread), []);
  }
  const report = compareFirewalls(left, right);
  assert.equal(report.verdict, 'different');
  assert.deepEqual([report.unsure, report.blockers], [[], []]);
  assert.deepEqual(report.differences.map(({ kind, services, left: old, right: fresh }) => [kind, services, old.rule, fresh.rule]), [
    ['opened', ['tcp 443'], null, 'users to dmz/users-print'],
    ['closed', ['tcp 53'], 'users-dns', null],
  ]);
});
