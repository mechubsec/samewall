import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import vm from 'node:vm';
import { build } from '../build.mjs';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const page = read('index.html');

// Modules that another task still has to add. Once a file exists, its placeholder is not used.
const placeholders = {
  'readers/index.js': "export function readConfig() { throw new Error('The readers are not built yet.'); }",
  'report.js': "export function toMarkdown() { return ''; }",
};
const overrides = Object.fromEntries(Object.entries(placeholders).filter(([path]) => !existsSync(new URL(`../src/${path}`, import.meta.url))));

const engineOf = (html) => JSON.parse(/<script type="text\/plain" id="engine">([\s\S]*?)<\/script>/.exec(html)[1]);
const mainOf = (html) => /<script>([\s\S]*?)<\/script>/.exec(html)[1];

test('index.html is what build.mjs makes from src/', () => {
  assert.ok(page === build(overrides), 'index.html is stale: run node build.mjs');
});

test('the policy allows exactly the pinned script, blob workers, inline styles and data images', () => {
  assert.equal([...page.matchAll(/<script/g)].length >= 2, true);
  const hash = createHash('sha256').update(mainOf(page)).digest('base64');
  const policy = /http-equiv="Content-Security-Policy" content="([^"]*)"/.exec(page)[1];
  assert.equal(policy, `default-src 'none'; script-src 'sha256-${hash}'; worker-src blob:; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'`);
});

test('nothing loads from the network and nothing is stored', () => {
  const markup = page.replace(/<script[\s\S]*?<\/script>/g, '');
  assert.doesNotMatch(markup, /\b(src|href|srcset|action)\s*=\s*["'](?!data:)/);
  assert.doesNotMatch(markup, /url\(|@import/);
  assert.doesNotMatch(mainOf(page) + engineOf(page), /localStorage|sessionStorage|indexedDB|document\.cookie|fetch\(|XMLHttpRequest|sendBeacon|WebSocket|importScripts|EventSource/);
});

test('the engine block cannot end its element, and its code loads and listens', () => {
  const block = /<script type="text\/plain" id="engine">([\s\S]*?)<\/script>/.exec(page)[1];
  assert.doesNotMatch(block, /</);
  const self = {};
  vm.runInNewContext(engineOf(page), { self });
  assert.equal(typeof self.onmessage, 'function');
});

test('the build gives each module its own scope and refuses what it cannot inline', () => {
  const worker = "import { one } from './a.js';\nimport { two as other } from './b.js';\nself.result = one + other;";
  const modules = { 'worker.js': worker, 'a.js': 'const hidden = 1;\nexport const one = hidden;', 'b.js': 'const hidden = 2;\nexport const two = hidden;' };
  const self = {};
  vm.runInNewContext(engineOf(build({ ...overrides, ...modules })), { self });
  assert.equal(self.result, 3);
  assert.throws(() => build({ ...modules, 'b.js': 'export const unrelated = 2;' }), /does not export two/);
  assert.throws(() => build({ ...modules, 'b.js': 'const two = 2;\nexport { two };' }), /cannot inline/);
});

test('config text has no way into the DOM as markup', () => {
  for (const name of readdirSync(new URL('../src/', import.meta.url), { recursive: true }).filter((each) => /\.(js|html)$/.test(each))) {
    assert.doesNotMatch(read(`src/${name}`), /\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|new DOMParser|\beval\(|new Function/, name);
  }
});
