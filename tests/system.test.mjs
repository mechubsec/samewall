// Whole-system checks: config text in, verdict out. The long versions run with SAMEWALL_LONG=1.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { compareFirewalls } from '../src/compare.js';
import { parseIp } from '../src/ip.js';
import { pairLinks, parseMap } from '../src/links.js';
import { variableName } from '../src/model.js';
import { outcomeOf } from '../src/oracle.js';
import { readConfig } from '../src/readers/index.js';
import { measure } from '../tools/speed.mjs';
import {
  CHANGES, KINDS, REWRITES, SAMPLES, deletions, edit, firstDifference, insertions, mapBetween, oracleDisagreements, pathTo, sampleOf,
} from './mutate.mjs';

const LONG = process.env.SAMEWALL_LONG === '1';
const compare = (left, right, mapText = '') => compareFirewalls(readConfig(left), readConfig(right), { mapText });
const summary = (report) => [report.verdict, ...report.blockers, ...report.differences.map((each) => each.text), ...report.unsure.map((each) => each.text)].join('\n');

/** Up to `count` items spread evenly over the list; all of them in the long run. */
const spread = (list, count) => (LONG ? list : list.filter((_, index) => index % Math.ceil(list.length / count) === 0));

// ---- The same office in every dialect ----

test('the office is the same in all four dialects, and curly against display set', () => {
  const firewalls = SAMPLES.map((sample) => readConfig(sample.text));
  SAMPLES.forEach((left, i) => SAMPLES.slice(i + 1).forEach((right, offset) => {
    const report = compareFirewalls(firewalls[i], firewalls[i + 1 + offset], { mapText: mapBetween(left, right) });
    assert.deepEqual([report.verdict, report.blockers, report.assumptions], ['same', [], []], `${left.file} against ${right.file}: ${summary(report)}`);
  }));
});

// ---- A config against itself ----

// An invented statement inside one rule.
const UNREAD = new Map([
  ['office.srx.set', [['policy hq-rdp then permit', 'policy hq-rdp then permit\nset security policies from-zone vpn to-zone trust policy hq-rdp match x-invented-knob 5']]],
  ['office.srx.conf', [['policy hq-rdp {\n', 'policy hq-rdp {\n                x-invented-knob 5;\n']]],
  ['office.fortigate.conf', [['set name "hq-rdp"', 'set name "hq-rdp"\n        set x-invented-knob enable']]],
  ['office.panos.xml', [['<entry name="hq-rdp">', '<entry name="hq-rdp"><x-invented-knob>yes</x-invented-knob>']]],
  ['office.asa.cfg', [['object RDP-HOSTS eq 3389', 'object RDP-HOSTS eq 3389 x-invented-knob']]],
]);

test('each sample is the same as itself, also with an unread statement in it', () => {
  for (const sample of SAMPLES) {
    for (const text of [sample.text, edit(sample.text, UNREAD.get(sample.file))]) {
      const report = compare(text, text);
      assert.deepEqual([report.verdict, report.blockers], ['same', []], `${sample.file}: ${summary(report)}`);
    }
    assert.equal(compare(sample.text, edit(sample.text, UNREAD.get(sample.file))).verdict, 'cannot-tell', sample.file);
  }
});

// ---- Planted changes and harmless rewrites ----

/** Run the report's own example through the oracle: it must be treated differently. */
function assertExample(old, fresh, difference) {
  const [left, right] = [readConfig(old), readConfig(fresh)];
  const table = pairLinks(left, right, parseMap('').entries);
  const { example, ipVersion } = difference;
  const row = table.rows.find((each) => example.from === (each.left === each.right ? each.left : `${each.left} / ${each.right}`));
  const protocols = { icmp: 1, tcp: 6, udp: 17, icmp6: 58, sctp: 132 };
  const packet = {
    family: ipVersion, ingress: row.id, egress: 0, protocol: protocols[example.protocol] ?? Number(example.protocol),
    source: parseIp(example.source).value, sourcePort: example.sourcePort ?? 0,
    destination: parseIp(example.destination).value, destinationPort: example.destinationPort ?? 0, conditions: new Map(),
  };
  const one = outcomeOf(left, 'left', table.leftId, packet).outcome;
  const other = outcomeOf(right, 'right', table.rightId, packet).outcome;
  assert.notDeepEqual(one, other, `the example is treated the same: ${JSON.stringify(example)}`);
  if (difference.kind === 'opened') assert.deepEqual([one.kind, other.kind], ['drop', 'forward']);
  if (difference.kind === 'closed') assert.deepEqual([one.kind, other.kind], ['forward', 'drop']);
}

// SRX names a rule "from to to/name".
const ruleName = (name) => name?.split('/').at(-1) ?? null;

for (const [file, changes] of CHANGES) {
  test(`planted changes are found with their kind, cause and rule: ${file}`, () => {
    const planted = changes(sampleOf(file).text);
    assert.deepEqual(planted.map(([kind]) => kind), KINDS);
    for (const [kind, old, fresh, expected] of planted) {
      const report = compare(old, fresh);
      assert.equal(report.verdict, 'different', `${kind}: ${summary(report)}`);
      const found = report.differences.find((each) => [each.kind, each.cause, ruleName(each.left.rule), ruleName(each.right.rule)].join() === expected.join());
      assert.ok(found, `${kind}: expected ${expected}, got ${JSON.stringify(report.differences.map((each) => [each.kind, each.cause, each.left.rule, each.right.rule]))}`);
      assertExample(old, fresh, found);
    }
  });
}

test('harmless rewrites are the same', () => {
  for (const [file, rewrites] of REWRITES) {
    for (const [kind, old, fresh] of rewrites(sampleOf(file).text)) {
      assert.notEqual(old, fresh, `${file}, ${kind}: nothing was rewritten`);
      const report = compare(old, fresh);
      assert.deepEqual([report.verdict, report.blockers], ['same', []], `${file}, ${kind}: ${summary(report)}`);
    }
  }
});

// ---- Unknown and widening statements ----

// An invented statement that ends in "same" without being listed. Harmless: it names something no rule uses, or
// sits in a part that the spec does not compare. Fault: the reader passes over it in a part that affects outcomes.
const HARMLESS = new Map([
  ['office.srx.set', ({ added }) => /^set (version|system|security nat proxy-arp)\b/.test(added)
    || /^set (interfaces( \S+ unit)?|security zones security-zone|security address-book global address|applications application|security nat destination pool) x-invented-knob$/.test(added)],
  ['office.srx.conf', ({ path }) => /^system \{|proxy-arp/.test(path)],
  ['office.fortigate.conf', ({ path }) => /^($|config system global|config vpn ipsec phase1-interface)/.test(path)],
  // A childless element in a rulebase holds no rule.
  ['office.panos.xml', ({ added }) => /deviceconfig|rulebase( after (security|nat))?$/.test(added)],
  ['office.asa.cfg', ({ path }) => /^(crypto|class-map|policy-map)/.test(path)],
]);
const FAULTS = new Map([
  // panos.js passes over unknown children of these: ethernet ports, interface type containers, member lists,
  // vsys import, routing-table/ip and ipv6, and a second next hop.
  ['office.panos.xml', ({ added }) => /network\/(interface|virtual-router\/entry)|import/.test(added)],
]);

for (const sample of SAMPLES) {
  test(`an invented statement is never "same": ${sample.file}`, () => {
    const base = readConfig(sample.text);
    const skipped = [];
    for (const place of spread(insertions(sample), 12)) {
      let firewall;
      try {
        firewall = readConfig(place.text);
      } catch (error) {
        assert.equal(error.name, 'ReaderError', `line ${place.at}: ${error.message}`);
        continue;
      }
      if (compareFirewalls(base, firewall).verdict !== 'same') continue;
      if (firewall.notCompared.some((each) => each.lines.includes(place.at))) continue;
      const found = { ...place, path: pathTo(place.text, place.at) };
      if (!HARMLESS.get(sample.file)(found) && !FAULTS.get(sample.file)?.(found)) skipped.push(`line ${place.at}: ${place.added.trim()} (${found.path})`);
    }
    assert.deepEqual(skipped, []);
  });
}

test('real statements that widen a rule are never "same"', () => {
  const cases = [
    ['office.fortigate.conf', 'set name "users-web"', 'set name "users-web"\n        set internet-service enable\n        set internet-service-name "Google-Web"'],
    ['office.srx.set', 'policy hq-rdp then permit', 'policy hq-rdp then permit\nset security policies from-zone vpn to-zone trust policy hq-rdp match dynamic-application junos:SSH'],
    ['office.panos.xml', '<entry name="hq-rdp">', '<entry name="hq-rdp"><source-hip><member>managed</member></source-hip>'],
    ['office.asa.cfg', 'object RDP-HOSTS eq 3389', 'object RDP-HOSTS eq 3389 time-range NIGHTS'],
  ];
  for (const [file, from, to] of cases) {
    const report = compare(sampleOf(file).text, edit(sampleOf(file).text, [[from, to]]));
    assert.notEqual(report.verdict, 'same', `${file}: ${to}`);
  }
});

test('a Panorama-managed config without pushed rules is never "same", not even as itself', () => {
  const text = edit(sampleOf('office.panos.xml').text, [['<hostname>office-fw</hostname>', '<hostname>office-fw</hostname><panorama><local-panorama><panorama-server>10.1.1.1</panorama-server></local-panorama></panorama>']]);
  assert.notEqual(compare(text, text).verdict, 'same');
});

// ---- Deleted lines ----

for (const sample of SAMPLES) {
  test(`no deleted line hides a difference behind "same": ${sample.file}`, () => {
    const base = readConfig(sample.text);
    for (const { at, removed, text } of spread(deletions(sample), 12)) {
      let firewall;
      try {
        firewall = readConfig(text);
      } catch (error) {
        // The ASA reader has one known crash, see the todo test below.
        if (sample.format !== 'asa') assert.equal(error.name, 'ReaderError', `line ${at}: ${error.message}`);
        continue;
      }
      if (compareFirewalls(base, firewall).verdict !== 'same') continue;
      assert.equal(firstDifference(base, firewall, '', LONG ? 20_000 : 2000), null, `without line ${at}: ${removed}`);
    }
  });
}

// ---- Known faults, outside the files of this task. They run and are reported, without failing the suite. ----

test('IPv6 arriving on an SRX interface without family inet6 is not forwarded', { todo: 'the model has no per-link IP version' }, () => {
  const config = (family) => `set security forwarding-options family inet6 mode flow-based
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:ffff::2/64
set interfaces ge-0/0/1 unit 0 family inet address 10.1.10.1/24
${family}
set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:ffff::1
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces ge-0/0/1.0
set security policies global policy all match source-address any destination-address any application any
set security policies global policy all then permit`;
  assert.notEqual(compare(config('set interfaces ge-0/0/1 unit 0 family inet6'), config('')).verdict, 'same');
});

test('PAN-OS: a second next hop is listed', { todo: 'panos.js reads only the first child of nexthop' }, () => {
  const { text } = sampleOf('office.panos.xml');
  const changed = edit(text, [['<ip-address>203.0.113.1</ip-address>', '<ip-address>203.0.113.1</ip-address><x-invented-knob>yes</x-invented-knob>']]);
  assert.notEqual(compare(text, changed).verdict, 'same');
});

test('ASA: two nat lines under one object are a ReaderError or unread, not a crash', { todo: 'asa.js builds two rules with one name' }, () => {
  const { text } = sampleOf('office.asa.cfg');
  assert.doesNotThrow(() => readConfig(edit(text, [['object network FILE-SERVER\n nat', ' nat']])));
});

// ---- The oracle and the sets ----

test('the oracle and the sets agree on every packet', () => {
  for (const sample of SAMPLES) {
    const { wrong, kinds } = oracleDisagreements(sample.text, LONG ? 100_000 : 10_000);
    assert.equal(wrong.length, 0, `${sample.file}: ${JSON.stringify(wrong[0], (_, value) => (typeof value === 'bigint' ? String(value) : value))}`);
    assert.ok(kinds.has('forward') && kinds.has('drop'), `${sample.file} reached only ${[...kinds]}`);
  }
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
