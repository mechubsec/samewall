import test from 'node:test';
import assert from 'node:assert/strict';
import { anyMatch, checkModel, newFirewall, outcomeKey, sourceText, variableName } from '../src/model.js';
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
