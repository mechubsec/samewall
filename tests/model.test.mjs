import test from 'node:test';
import assert from 'node:assert/strict';
import { anyMatch, checkModel, newFirewall, outcomeKey, sourceText, unreadVariable, variableName, learnedBase } from '../src/model.js';
import { blocksOf, formatRange, parsePrefix, rangeOf } from '../src/ip.js';

const link = (name) => ({ name, zone: null, kind: 'port', addresses: [], dynamicAddress: false, enabled: true, lines: [1] });
const rule = (extra) => ({ name: 'r1', lines: [2], in: 'any', out: 'any', match: anyMatch(), action: 'permit', snat: null, unread: [], ...extra });
const firewall = (rules) => ({ ...newFirewall('srx'), links: [link('a')], stages: [{ rules, otherwise: [{ in: 'any', out: 'any', action: 'drop' }] }] });

test('checkModel accepts a small firewall and names what is wrong with a bad one', () => {
  assert.equal(checkModel(firewall([rule()])).links.length, 1);
  assert.throws(() => checkModel(firewall([rule({ in: ['b'] })])), /rule r1 names an unknown link b/);
  assert.throws(() => checkModel(firewall([rule(), rule()])), /repeated name r1/);
  assert.throws(() => checkModel({ ...firewall([]), stages: [] }), /stages is empty/);
  const ports = rule();
  ports.match.services.terms[0].destinationPorts = [80, 80];
  assert.throws(() => checkModel(firewall([ports])), /ports on a protocol without ports/);
});

test('ranges split into aligned blocks and print the short way', () => {
  const range = { family: 4, low: 0x0a000001n, high: 0x0a000006n };
  assert.deepEqual(blocksOf(range).map(({ bits }) => bits), [0, 1, 1, 0]);
  assert.equal(formatRange(range), '10.0.0.1-10.0.0.6');
  assert.equal(formatRange(rangeOf(parsePrefix('10.1.2.3/24'))), '10.1.2.0/24');
  assert.equal(formatRange(rangeOf(parsePrefix('2001:db8::/32'))), '2001:db8::/32');
  assert.deepEqual(blocksOf(rangeOf(parsePrefix('0.0.0.0/0'))), [{ low: 0n, bits: 32 }]);
});

test('one-sided conditions never share a variable, and equal translations have equal text', () => {
  const each = { key: 'fqdn:a', shared: false };
  assert.notEqual(variableName('left', 'source', each), variableName('right', 'source', each));
  assert.equal(variableName('left', 'source', { ...each, shared: true }), variableName('right', 'source', { ...each, shared: true }));
  assert.equal(sourceText([{ family: 4, low: 2n, high: 3n }, { family: 4, low: 0n, high: 1n }]), sourceText([{ family: 4, low: 0n, high: 3n }]));
  const forward = { kind: 'forward', egress: 1, nextHop: null, destination: { offset: 0n, portOffset: 0 }, source: '' };
  assert.notEqual(outcomeKey(forward), outcomeKey({ ...forward, nextHop: '192.0.2.1' }));
});

test('an unread variable names the whole rule and leaves out what is only for display', () => {
  const entry = { line: 3, text: 'x y', key: 'x y', shared: true };
  const ids = new Map([['a', 0], ['b', 1]]);
  const box = { ...firewall([]), links: [link('a'), link('b')] };
  const name = (extra, firewallUsed = box, linkIds = ids, side = 'left') => unreadVariable(side, 'match', rule({ unread: [entry], ...extra }), linkIds, firewallUsed);
  const base = name({});
  assert.match(base, /^rule unread match \{/);
  assert.equal(name({}, box, ids, 'right'), base);
  assert.equal(name({ name: 'other', lines: [9], unread: [{ ...entry, line: 8, text: 'X  Y' }] }), base);
  assert.equal(name({ in: ['b', 'a'] }), name({ in: ['left-a', 'left-b'] }, box, new Map([['left-a', 0], ['left-b', 1]])));
  assert.notEqual(name({ in: ['a'] }), base);
  assert.notEqual(name({ action: 'drop' }), base);
  assert.notEqual(name({ snat: { kind: 'egress-address', ranges: [], map: [] } }), base);
  assert.notEqual(name({ unread: [{ ...entry, key: 'z' }] }), base);
  assert.notEqual(unreadVariable('left', 'action', rule({ unread: [entry] }), ids, box), base);
  assert.match(name({ unread: [entry, { ...entry, key: 'z', shared: false }] }), /^left! rule unread match /);

  const oneSided = anyMatch();
  oneSided.conditions = [[{ key: 'app:x', label: 'x', shared: false, assumption: false, lines: [1] }]];
  assert.match(name({ match: oneSided }), /^left! /);

  // A rule that names a dnat rule is the same rule only if that dnat rule is.
  const dnat = (to) => ({ name: 'n', lines: [1], in: 'any', originalOut: 'any', match: anyMatch(), family: 4, map: [{ low: 1n, high: 1n, toLow: to }], ports: [], forcesOut: null, unread: [] });
  const after = { ...anyMatch(), dnat: ['n'] };
  const renamed = { ...anyMatch(), dnat: ['m'] };
  const one = name({ match: after }, { ...box, dnat: [dnat(2n)] });
  assert.equal(name({ match: renamed }, { ...box, dnat: [{ ...dnat(2n), name: 'm' }] }), one);
  assert.notEqual(name({ match: after }, { ...box, dnat: [dnat(3n)] }), one);
});

test('learnedBase: the vendor default distance is shared, any other rank is its vendor\'s own', () => {
  const of = (vendor, preference, extra = {}, family = 4) => learnedBase({ vendor, learnsRoutes: extra }, '0 -', { length: 8, preference, family }).slice('0 - /8 '.length);
  assert.equal(of('fortigate', 10 * 65536 + 1024), 'fortigate 656384');
  assert.equal(of('fortigate', 10 * 65536 + 1024, {}, 6), 'default');
  assert.equal(of('fortigate', 10 * 65536 + 1, {}, 6), 'fortigate 655361');
  assert.equal(of('srx', 5), 'default');
  assert.equal(of('asa', 1), 'default');
  assert.equal(of('fortigate', 10 * 65536 + 1), 'default');
  assert.equal(of('fortigate', 10 * 65536 + 100), 'fortigate 655460');
  assert.equal(of('panos', 10 * 65536 + 10), 'default');
  assert.equal(of('panos', 10 * 65536 + 20), 'panos 655380');
  assert.equal(of('srx', 5, { byLease: true }), 'srx 5');
  assert.equal(learnedBase({ vendor: 'asa', learnsRoutes: {} }, 'drop', null), 'no route');
});
