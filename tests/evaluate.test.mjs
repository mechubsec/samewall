import test from 'node:test';
import assert from 'node:assert/strict';
import { parseIp, parsePrefix, rangeOf } from '../src/ip.js';
import { anyMatch, checkModel, newFirewall, outcomeKey, unreadVariable } from '../src/model.js';
import { alignedBlocks, evaluate, withinLimits } from '../src/evaluate.js';
import { pairLinks } from '../src/links.js';
import { outcomeOf } from '../src/oracle.js';
import { createSets } from '../src/sets.js';

const ip = (text) => parseIp(text).value;
const range = (text) => rangeOf(parsePrefix(text));
const addresses = (text) => ({ ranges: [range(text)], conditions: [], negated: false });
const link = (name, address, extra = {}) => ({
  name, zone: name, kind: 'port', addresses: [parsePrefix(address)], dynamicAddress: false, enabled: true, lines: [1], ...extra,
});
const route = (prefix, out, nextHop = null) => ({ family: 4, prefix: parsePrefix(prefix), out, nextHop, preference: 1, lines: [1] });
const match = (extra = {}) => ({ ...anyMatch(), destinationView: 'translated', ...extra });
const rule = (name, extra = {}) => ({ name, lines: [1], in: 'any', out: 'any', match: match(), action: 'permit', snat: null, unread: [], ...extra });
const dnatRule = (name, extra = {}) => ({
  name, lines: [1], in: ['wan'], originalOut: 'any', match: match({ destinationView: 'original', destination: addresses('203.0.113.3') }),
  family: 4, map: [{ low: ip('203.0.113.3'), high: ip('203.0.113.3'), toLow: ip('10.1.20.10') }], ports: [{ low: 8443n, high: 8443n, toLow: 22n }], forcesOut: null, unread: [], ...extra,
});
const firewall = ({ rules = [rule('all')], ...extra } = {}) => checkModel({
  ...newFirewall('srx'),
  links: [link('wan', '203.0.113.2/29'), link('lan', '10.1.10.1/24'), link('dmz', '10.1.20.1/24')],
  routes: [route('0.0.0.0/0', 'wan', '203.0.113.1')],
  stages: [{ rules, otherwise: [{ in: 'any', out: 'any', action: 'drop' }] }],
  ...extra,
});

const run = (box, family = 4) => {
  const sets = createSets({ family });
  const table = pairLinks(box, box, []);
  return { sets, table, result: evaluate(sets, box, 'left', table, family) };
};
const packet = (from, source, to, extra = {}) => ({
  family: 4, ingress: ['wan', 'lan', 'dmz'].indexOf(from), egress: 0, protocol: 6, source: ip(source), sourcePort: 40000,
  destination: ip(to), destinationPort: 443, conditions: new Map(), ...extra,
});
const keyOf = ({ sets, result }, each) => result.outcomes.filter((one) => sets.has(one.set, each)).map((one) => one.key);

test('outcomes are disjoint and together every packet that exists', () => {
  const { sets, result } = run(firewall({ dnat: [dnatRule('one')] }));
  let union = sets.EMPTY;
  for (const { set } of result.outcomes) {
    assert.equal(sets.and(union, set), sets.EMPTY);
    union = sets.or(union, set);
  }
  assert.equal(union, result.domain);
  assert.deepEqual(result.egressUnknown, []);
});

test('each kind of outcome, with translated address, port and source', () => {
  const box = run(firewall({
    dnat: [dnatRule('one')],
    snat: [{ name: 's', lines: [1], in: ['lan'], out: ['wan'], outView: 'final', match: match(), to: { kind: 'egress-address', ranges: [], map: [] }, unread: [] }],
  }));
  const offset = ip('10.1.20.10') - ip('203.0.113.3');
  assert.deepEqual(keyOf(box, packet('wan', '198.51.100.9', '203.0.113.3', { destinationPort: 8443 })), [`forward 2 - ${offset}:-8421 -`]);
  assert.deepEqual(keyOf(box, packet('lan', '10.1.10.5', '198.51.100.7')), ['forward 0 203.0.113.1 0:0 203.0.113.2']);
  assert.deepEqual(keyOf(box, packet('lan', '10.1.10.5', '10.1.20.1')), ['self']);
  assert.deepEqual(keyOf(box, packet('lan', '10.1.10.5', '10.1.10.9')), ['same-link']);
});

test('explain names the deciding rule, NAT rule and reason for the packets given', () => {
  const box = run(firewall({ dnat: [dnatRule('one')], rules: [rule('first', { match: match({ destination: addresses('10.1.20.10') }) })] }));
  const { sets, result } = box;
  const only = (from, to) => [...result.explain(sets.and(
    sets.and(sets.range('ingress', from, from), sets.range('destination', ip(to), ip(to))),
    sets.and(sets.range('protocol', 6, 6), sets.range('destinationPort', 443, 443)),
  ))].map((each) => [each.reason, each.rule, each.dnat, each.outcome.kind]);
  assert.deepEqual(only(0, '203.0.113.3'), [['rule', 'first', 'one', 'forward']]);
  assert.deepEqual(only(1, '10.1.20.9'), [['default', null, null, 'drop']]);
});

test('learned routes leave the egress to the packet, under a reason key', () => {
  const box = run(firewall({ learnsRoutes: { yes: true, why: 'bgp' } }));
  assert.deepEqual(box.result.egressUnknown.map((each) => each.key), ['learned over 0 203.0.113.1 /0 srx 1']);
  const outbound = packet('lan', '10.1.10.5', '198.51.100.7');
  assert.deepEqual(keyOf(box, { ...outbound, egress: 2 }), ['forward 2 - 0:0 -']);
  assert.ok(box.sets.has(box.result.egressUnknown[0].set, outbound));
});

test('an unread rule follows its two variables', () => {
  const odd = rule('odd', { action: 'drop', unread: [{ line: 1, text: 'odd', key: 'odd', shared: false }] });
  const box = firewall({ rules: [odd, rule('all')] });
  const built = run(box);
  const outbound = packet('lan', '10.1.10.5', '198.51.100.7');
  const variables = (...which) => new Map(which.map((what) => [unreadVariable('left', what, odd, built.table.leftId, box), true]));
  assert.deepEqual(keyOf(built, outbound), ['forward 0 203.0.113.1 0:0 -']);
  assert.deepEqual(keyOf(built, { ...outbound, conditions: variables('match') }), ['drop']);
  assert.deepEqual(keyOf(built, { ...outbound, conditions: variables('match', 'action') }), ['forward 0 203.0.113.1 0:0 -']);
});

test('assumptions name the shared conditions that rest on one', () => {
  const assumed = { key: 'app:ssl', label: 'application ssl', shared: true, assumption: true, lines: [1] };
  const { result } = run(firewall({ rules: [rule('r', { match: match({ conditions: [[assumed]] }) })] }));
  assert.deepEqual([...result.assumptions], [['rule app:ssl', 'application ssl']]);
});

test('a piece is cut where both addresses line up', () => {
  assert.deepEqual(alignedBlocks({ low: 8n, high: 15n, toLow: 4n }, 32), [{ low: 8n, toLow: 4n, bits: 2 }, { low: 12n, toLow: 8n, bits: 2 }]);
  assert.equal(alignedBlocks({ low: 0n, high: 65535n, toLow: 1n }, 32), null);
});

test('a NAT mapping with too many parts becomes unread, not guessed at', () => {
  const huge = dnatRule('huge', { map: [{ low: 0n, high: 65535n, toLow: 1n }] });
  const [changed] = withinLimits(firewall({ dnat: [huge] })).dnat;
  assert.deepEqual([changed.map, changed.unread.length, changed.unread[0].shared], [[], 1, false]);
  const box = firewall({ dnat: [dnatRule('one')] });
  assert.equal(withinLimits(box), box);
});

test('IPv6 packets are dropped when nothing routes them', () => {
  const { result } = run(firewall(), 6);
  assert.deepEqual(result.outcomes.map((each) => each.key), ['drop']);
});

test('sets agree with the oracle for random packets through dnat, ports and negation', () => {
  const notWeb = { terms: [{ protocol: 6, sourcePorts: null, destinationPorts: [80, 443], icmp: null }], conditions: [], negated: true };
  const fw = firewall({
    dnat: [dnatRule('one', { map: [{ low: ip('198.51.100.3'), high: ip('198.51.100.12'), toLow: ip('10.1.20.8') }], match: match({ destinationView: 'original' }) })],
    rules: [rule('no', { match: match({ services: notWeb, destination: addresses('10.1.20.10') }), action: 'drop' }), rule('rest')],
  });
  const built = run(fw);
  let state = 7;
  const next = (count) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return Math.floor((state / 2 ** 32) * count); };
  for (let i = 0; i < 500; i++) {
    const each = packet(['wan', 'lan'][next(2)], '10.1.10.5', `198.51.100.${next(16)}`, { destinationPort: [22, 80, 443, 8443][next(4)] });
    if (next(3) === 0) each.destination = ip(`10.1.20.${next(16)}`);
    const expected = outcomeKey(outcomeOf(fw, 'left', built.table.leftId, each).outcome);
    assert.deepEqual(keyOf(built, each), [expected]);
  }
});
