// Whole-system checks: config text in, verdict out. The same office, planted changes and harmless rewrites.
// The other system-*.test.mjs files run at the same time; the long versions run with SAMEWALL_LONG=1.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { compareFirewalls } from '../src/compare.js';
import { parseIp } from '../src/ip.js';
import { pairLinks, parseMap } from '../src/links.js';
import { outcomeOf } from '../src/oracle.js';
import { readConfig } from '../src/readers/index.js';
import { toMarkdown } from '../src/report.js';
import { CHANGES, CONDITIONAL, KINDS, LEARNING, REWRITES, SAMPLES, compare, edit, mapBetween, sampleOf, summary } from './mutate.mjs';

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
  ['office.srx.set', [['policy hq-rdp then permit', 'policy hq-rdp then permit\nset security policies from-zone vpn to-zone trust policy hq-rdp match x-invented-knob Hunter2-value']]],
  ['office.srx.conf', [['policy hq-rdp {\n', 'policy hq-rdp {\n                x-invented-knob Hunter2-value;\n']]],
  ['office.fortigate.conf', [['set name "hq-rdp"', 'set name "hq-rdp"\n        set x-invented-knob Hunter2-value']]],
  ['office.panos.xml', [['<entry name="hq-rdp">', '<entry name="hq-rdp"><x-invented-knob>Hunter2-value</x-invented-knob>']]],
  ['office.asa.cfg', [['object RDP-HOSTS eq 3389', 'object RDP-HOSTS eq 3389 x-invented-knob Hunter2-value']]],
]);

test('each sample is the same as itself, also with an unread statement in it', () => {
  for (const sample of SAMPLES) {
    for (const text of [sample.text, edit(sample.text, UNREAD.get(sample.file))]) {
      const report = compare(text, text);
      assert.deepEqual([report.verdict, report.blockers], ['same', []], `${sample.file}: ${summary(report)}`);
    }
    const report = compare(sample.text, edit(sample.text, UNREAD.get(sample.file)));
    assert.equal(report.verdict, 'cannot-tell', sample.file);
    assert.ok(report.notUnderstood.some((each) => each.side === 'right'), sample.file);
    assert.ok(report.notUnderstood.every((each) => each.side === 'right'), sample.file);
    assert.doesNotMatch(toMarkdown(report), /Hunter2-value/, sample.file);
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

// ---- Conditions and learned routes ----

test('permit to deny for one application, user or schedule is "different, when" it applies', () => {
  for (const [file, cases] of CONDITIONAL) {
    for (const build of cases) {
      const [name, old, fresh, when] = build(sampleOf(file).text);
      const report = compare(old, fresh);
      assert.equal(report.verdict, 'different', `${file}, ${name}: ${summary(report)}`);
      assert.deepEqual(report.differences.map((each) => [each.kind, each.cause, each.when]), [['closed', 'policy', [when]]], `${file}, ${name}: ${summary(report)}`);
    }
  }
});

test('with BGP on both sides, another neighbor is "Same, if" and another static preference is not', () => {
  for (const [file, build] of LEARNING) {
    const [base, neighbor, preference] = build(sampleOf(file).text);
    assert.equal(compare(base, base).verdict, 'same', file);
    const moved = compare(base, neighbor);
    assert.deepEqual([moved.verdict, moved.headline], ['cannot-tell', 'Same, if these assumptions hold.'], `${file}: ${summary(moved)}`);
    assert.match(moved.assumptions.join(), /both firewalls learn the same routes/, file);
    const ranked = compare(base, preference);
    assert.notEqual(ranked.verdict, 'same', `${file}: ${summary(ranked)}`);
    assert.doesNotMatch(ranked.headline, /^Same/, file);
  }
});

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
