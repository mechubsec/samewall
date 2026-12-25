import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePrefix } from '../src/ip.js';
import { anyMatch, newFirewall } from '../src/model.js';
import { pairLinks, parseMap } from '../src/links.js';

const link = (name, addresses = [], extra = {}) => ({
  name, zone: null, kind: 'port', addresses: addresses.map(parsePrefix), dynamicAddress: false, enabled: true, lines: [1], ...extra,
});
const firewall = (vendor, links, rules = []) => ({
  ...newFirewall(vendor), links, stages: [{ rules, otherwise: [{ in: 'any', out: 'any', action: 'drop' }] }],
});
const rows = (table) => table.rows.map(({ left, right, how }) => [left, right, how]);
const pair = (left, right, mapText = '') => pairLinks(left, right, parseMap(mapText).entries);

test('parseMap reads pairs and none, and lists bad lines', () => {
  const { entries, problems } = parseMap('\uFEFF# old = new\r\nport1 = ge-0/0/0.0\r\n\r\nwan2=none\r\nnonsense\r\na = b = c\r\nnone = x\r\n');
  assert.deepEqual(entries, [{ left: 'port1', right: 'ge-0/0/0.0', line: 2 }, { left: 'wan2', right: null, line: 4 }]);
  assert.deepEqual(problems, [{ line: 5, text: 'nonsense' }, { line: 6, text: 'a = b = c' }, { line: 7, text: 'none = x' }]);
});

test('pairs by map, then by equal connected subnet across vendors, with both id maps', () => {
  const table = pair(
    firewall('fortigate', [link('wan1', ['203.0.113.2/29']), link('users', ['10.1.10.1/24'])]),
    firewall('srx', [link('ge-0/0/1.0', ['10.1.10.254/24']), link('ge-0/0/0.0', ['192.0.2.1/24'])]),
    'wan1 = ge-0/0/0.0',
  );
  assert.deepEqual(rows(table), [['wan1', 'ge-0/0/0.0', 'map'], ['users', 'ge-0/0/1.0', 'subnet']]);
  assert.deepEqual(table.rows.map((row) => row.id), [0, 1]);
  assert.deepEqual([...table.leftId], [['wan1', 0], ['users', 1]]);
  assert.deepEqual([...table.rightId], [['ge-0/0/0.0', 0], ['ge-0/0/1.0', 1]]);
  assert.deepEqual(table.problems, []);
});

test('pairs by name only for the same vendor', () => {
  const sides = (vendor) => pair(firewall('srx', [link('a', ['10.0.0.1/24'])]), firewall(vendor, [link('a', ['10.9.0.1/24'])]));
  assert.deepEqual(rows(sides('srx')), [['a', 'a', 'name']]);
  assert.deepEqual(rows(sides('asa')), [['a', null, null], [null, 'a', null]]);
});

test('none marks a link gone, on either side', () => {
  const table = pair(firewall('srx', [link('old', ['10.0.0.1/24'])]), firewall('asa', [link('new', ['10.9.0.1/24'])]), 'old = none\nnew = none');
  assert.deepEqual(rows(table), [['old', null, 'gone'], [null, 'new', 'gone']]);
});

test('an enabled addressed link that only any rules cover is unmapped; idle links get no row unless named', () => {
  const links = [
    link('extra', ['10.5.0.1/24']), link('zoned', [], { zone: 'dmz' }), link('dhcp', [], { dynamicAddress: true }),
    link('bare'), link('off', ['10.6.0.1/24'], { enabled: false }), link('named', [], { enabled: false }),
  ];
  const rules = [
    { name: 'all', in: 'any', out: 'any', match: anyMatch() },
    { name: 'one', in: ['named'], out: 'any', match: anyMatch() },
  ];
  const table = pair(firewall('srx', links, rules), firewall('asa', []));
  assert.deepEqual(rows(table), [['extra', null, null], ['zoned', null, null], ['dhcp', null, null], ['named', null, null]]);
});

test('links that share a subnet are never paired by guess', () => {
  const two = [link('a', ['10.0.0.1/24']), link('b', ['10.0.0.2/24'])];
  const one = [link('x', ['10.0.0.3/24'])];
  assert.deepEqual(rows(pair(firewall('srx', two), firewall('asa', one))), [['a', null, null], ['b', null, null], [null, 'x', null]]);
  assert.deepEqual(rows(pair(firewall('asa', one), firewall('srx', two))), [['x', null, null], [null, 'a', null], [null, 'b', null]]);
  // Settling one of them by hand leaves only one candidate.
  assert.deepEqual(rows(pair(firewall('srx', two), firewall('asa', one), 'a = none')), [['a', null, 'gone'], ['b', 'x', 'subnet']]);
});

test('link-local addresses and different masks do not pair links', () => {
  const table = pair(firewall('srx', [link('a', ['fe80::1/64', '10.0.0.1/24'])]), firewall('asa', [link('x', ['fe80::2/64', '10.0.0.1/25'])]));
  assert.deepEqual(rows(table), [['a', null, null], [null, 'x', null]]);
});

test('a bad map line is a problem, and its links are not paired another way', () => {
  const left = () => firewall('srx', [link('a', ['10.0.0.1/24']), link('b', ['10.1.0.1/24'])]);
  const unknown = pair(left(), left(), 'a = typo');
  assert.deepEqual(rows(unknown), [['a', null, null], ['b', 'b', 'name'], [null, 'a', null]]);
  assert.deepEqual(unknown.problems, ['line 1 of the link map: the new config has no link typo']);
  const twice = pair(left(), left(), 'a = a\nb = a');
  assert.deepEqual(rows(twice), [['a', null, null], ['b', null, null], [null, 'a', null], [null, 'b', null]]);
  assert.deepEqual(twice.problems, ['line 1 of the link map: a link appears on more than one line', 'line 2 of the link map: a link appears on more than one line']);
});

test('a link that none and another line both use pairs nothing', () => {
  const left = firewall('srx', [link('a', ['10.0.0.1/24'])]);
  const right = firewall('asa', [link('x', ['10.0.0.2/24'])]);
  for (const mapText of ['x = none\na = x', 'a = x\nx = none', 'a = none\na = x']) {
    const table = pair(left, right, mapText);
    assert.deepEqual(rows(table), [['a', null, null], [null, 'x', null]], mapText);
    assert.equal(table.problems.length, 2, mapText);
  }
  // The same name on both sides is two links: the old one is gone and the new one is taken.
  const renamed = pair(firewall('srx', [link('x'), link('a', ['10.0.0.1/24'])]), right, 'x = none\na = x');
  assert.deepEqual([rows(renamed), renamed.problems], [[['x', null, 'gone'], ['a', 'x', 'map']], []]);
});

test('more than 255 rows is an error', () => {
  const many = Array.from({ length: 256 }, (_, i) => link(`l${i}`, [], { zone: 'z' }));
  assert.throws(() => pair(firewall('srx', many), firewall('srx', many)), /more than 255 links/);
});
