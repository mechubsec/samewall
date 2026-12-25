// Whole-system checks: the real command line, speed, and faults the other checks found earlier.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { readConfig } from '../src/readers/index.js';
import { measure } from '../tools/speed.mjs';
import { SAMPLES, compare, edit, sampleOf } from './mutate.mjs';

// ---- Faults these checks found earlier ----

test('an SRX interface with and without family inet6 differs for the IPv6 that arrives on it', () => {
  const config = (family) => `set security forwarding-options family inet6 mode flow-based
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:ffff::2/64
set interfaces ge-0/0/1 unit 0 family inet address 10.1.10.1/24
${family}
set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:ffff::1
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces ge-0/0/1.0
set security policies global policy all match source-address any destination-address any application any
set security policies global policy all then permit`;
  const report = compare(config('set interfaces ge-0/0/1 unit 0 family inet6'), config(''));
  assert.deepEqual([report.verdict, report.differences.map((each) => [each.kind, each.ipVersion])], ['different', [['closed', 6]]]);
});

test('PAN-OS: a second next hop is listed', () => {
  const { text } = sampleOf('office.panos.xml');
  const changed = edit(text, [['<ip-address>203.0.113.1</ip-address>', '<ip-address>203.0.113.1</ip-address><x-invented-knob>yes</x-invented-knob>']]);
  assert.notEqual(compare(text, changed).verdict, 'same');
});

test('ASA: two nat lines under one object are a ReaderError or unread, not a crash', () => {
  const { text } = sampleOf('office.asa.cfg');
  assert.doesNotThrow(() => readConfig(edit(text, [['object network FILE-SERVER\n nat', ' nat']])));
});

test('200 rules a side finish quickly', () => {
  const { milliseconds, report } = measure(200);
  assert.equal(report.verdict, 'different');
  assert.ok(milliseconds < 20_000, `${milliseconds} ms`);
});


// ---- End to end ----

const root = mkdtempSync(join(tmpdir(), 'samewall-system-'));
after(() => rmSync(root, { recursive: true, force: true }));
const file = (name, content) => {
  writeFileSync(join(root, name), content);
  return join(root, name);
};
const bin = fileURLToPath(new URL('../bin/samewall.js', import.meta.url));
const run = (...args) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });

test('command line: Windows line endings, byte order mark, the same file twice, a different file', () => {
  for (const { file: name, text } of SAMPLES) {
    const clean = file(name, text);
    const windows = file(`windows-${name}`, `\uFEFF${text.replaceAll('\n', '\r\n')}`);
    for (const pair of [[clean, clean], [clean, windows]]) {
      const { status, stdout, stderr } = run(...pair);
      assert.deepEqual([status, stderr], [0, ''], `${name}: ${stdout}${stderr}`);
      assert.match(stdout, /^SAME\n/);
    }
  }
  const { file: name, text } = sampleOf('office.srx.set');
  const { status, stdout } = run(join(root, name), file('changed.set', edit(text, [['policy hq-app then permit', 'policy hq-app then deny']])));
  assert.equal(status, 1);
  assert.match(stdout, /^DIFFERENT\n/);
});

test('command line: wrong input is an error with one clear line, never "same"', () => {
  const srx = sampleOf('office.srx.set').text;
  const cases = [
    ['empty', '', /is empty/],
    ['blank', '\r\n\r\n', /is empty/],
    ['binary', Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0, 1, 2, 3, 0xff, 0xfe, 0, 0, 10, 0x90]), /does not look like a config/],
    ['log', 'Dec 25 00:00:01 fw sshd[1]: Accepted publickey\nDec 25 00:00:02 fw kernel: link up\n', /does not look like a config/],
    // Each sample cut in the middle of a line.
    ...SAMPLES.filter((sample) => sample.format !== 'set').map((sample) => [`cut-${sample.file}`, sample.text.slice(0, Math.floor(sample.text.length * 0.6)), /./]),
  ];
  const good = file('good.set', srx);
  for (const [name, content, message] of cases) {
    const bad = file(name, content);
    for (const pair of [[bad, good], [bad, bad]]) {
      const { status, stdout, stderr } = run(...pair);
      assert.deepEqual([status, stdout], [3, ''], `${name}: ${stdout}`);
      assert.match(stderr, /^samewall: [^\n]+\n$/);
      assert.match(stderr, message, name);
    }
  }
});
