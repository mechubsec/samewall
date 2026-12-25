import test from 'node:test';
import assert from 'node:assert/strict';
import { parseIp, parsePrefix, rangeOf } from '../src/ip.js';
import { anyMatch, checkModel, newFirewall, unreadVariable } from '../src/model.js';
import { outcomeOf } from '../src/oracle.js';

const ip = (text) => parseIp(text).value;
const range = (text) => rangeOf(parsePrefix(text));
const piece = (from, to) => ({ low: ip(from), high: ip(from), toLow: ip(to) });
const addresses = (text, extra = {}) => ({ ranges: [range(text)], conditions: [], negated: false, ...extra });
const condition = (key, shared = true) => ({ key, label: key, shared, assumption: false, lines: [1] });
const unreadLine = { line: 1, text: 'odd', key: 'odd', shared: false };

const link = (name, address, extra = {}) => ({
  name, zone: null, kind: 'port', addresses: address ? [parsePrefix(address)] : [], dynamicAddress: false, enabled: true, lines: [1], ...extra,
});
const route = (prefix, out, nextHop = null, preference = 1) => ({ family: 4, prefix: parsePrefix(prefix), out, nextHop, preference, lines: [1] });
const match = (extra = {}) => ({ ...anyMatch(), destinationView: 'translated', ...extra });
const rule = (name, extra = {}) => ({ name, lines: [1], in: 'any', out: 'any', match: match(), action: 'permit', snat: null, unread: [], ...extra });
const dnatRule = (name, extra = {}) => ({
  name, lines: [1], in: ['wan'], originalOut: 'any', match: match({ destinationView: 'original', destination: addresses('203.0.113.3') }),
  family: 4, map: [piece('203.0.113.3', '10.1.20.10')], ports: [], forcesOut: null, unread: [], ...extra,
});
const snatRule = (name, to, extra = {}) => ({
  name, lines: [1], in: 'any', out: ['wan'], outView: 'final', match: match(), to: { ranges: [], map: [], ...to }, unread: [], ...extra,
});

const NAMES = ['wan', 'lan', 'dmz'];
const ids = new Map(NAMES.map((name, id) => [name, id]));
const firewall = ({ rules = [rule('all')], stages, links, ...extra } = {}) => checkModel({
  ...newFirewall('srx'),
  links: links ?? [link('wan', '203.0.113.2/29'), link('lan', '10.1.10.1/24'), link('dmz', '10.1.20.1/24')],
  routes: [route('0.0.0.0/0', 'wan', '203.0.113.1')],
  stages: stages ?? [{ rules, otherwise: [{ in: 'any', out: 'any', action: 'drop' }] }],
  ...extra,
});
const packet = (from, source, to, extra = {}) => ({
  ingress: ids.get(from), egress: 0, family: 4, protocol: 6, source: ip(source), sourcePort: 40000,
  destination: ip(to), destinationPort: 443, conditions: new Map(), ...extra,
});
const on = (...names) => ({ conditions: new Map(names.map((name) => [name, true])) });
const run = (box, each) => outcomeOf(box, 'left', ids, each);
const unreadOn = (box, unreadRule, ...whats) => on(...whats.map((what) => unreadVariable('left', what, unreadRule, ids, box)));
const originalEgress = (reason, row) => `rule original egress ${reason} ${row}`;

const same = { offset: 0n, portOffset: 0 };
const dropped = { kind: 'drop', egress: null, nextHop: null, destination: same, source: '' };
const forward = (egress, nextHop = null, extra = {}) => ({ kind: 'forward', egress: ids.get(egress), nextHop, destination: same, source: '', ...extra });
const outbound = packet('lan', '10.1.10.5', '198.51.100.7');
const inbound = packet('wan', '198.51.100.9', '203.0.113.3');
const toServer = { offset: ip('10.1.20.10') - ip('203.0.113.3'), portOffset: 0 };

test('decision 1: the first dnat rule that matches wins, and unread rules follow their variables', () => {
  const box = firewall({ dnat: [dnatRule('one'), dnatRule('two', { map: [piece('203.0.113.3', '10.1.20.20')] })] });
  assert.deepEqual(run(box, inbound), { outcome: forward('dmz', null, { destination: toServer }), egressReason: null, rule: 'all', dnat: 'one', snat: null });
  assert.equal(run(box, packet('lan', '10.1.10.5', '203.0.113.3')).dnat, null);

  const unsure = firewall({ dnat: [dnatRule('odd', { in: ['dmz'], unread: [unreadLine] })] });
  assert.equal(run(unsure, inbound).dnat, null);
  const matched = run(unsure, { ...inbound, ...unreadOn(unsure, unsure.dnat[0], 'match') });
  assert.deepEqual([matched.dnat, matched.outcome.kind], ['odd', 'same-link']);
  const translated = run(unsure, { ...inbound, ...unreadOn(unsure, unsure.dnat[0], 'match', 'action') });
  assert.deepEqual(translated.outcome, forward('dmz', null, { destination: toServer }));
});

test('decision 1: originalOut looks at the route of the original destination', () => {
  assert.equal(run(firewall({ dnat: [dnatRule('one', { originalOut: ['wan'] })] }), inbound).dnat, 'one');
  assert.equal(run(firewall({ dnat: [dnatRule('one', { originalOut: ['lan'] })] }), inbound).dnat, null);
});

test('decision 2: ports move with the address, and an empty map changes nothing', () => {
  const box = firewall({ dnat: [dnatRule('one', { ports: [{ low: 443n, high: 443n, toLow: 22n }] })] });
  assert.deepEqual(run(box, inbound).outcome.destination, { offset: toServer.offset, portOffset: -421 });
  const empty = firewall({ dnat: [dnatRule('none', { map: [], ports: [{ low: 443n, high: 443n, toLow: 22n }] }), dnatRule('later')] });
  assert.equal(run(empty, inbound).outcome.kind, 'same-link');
  // An ICMP type and code are not a port.
  assert.equal(run(box, { ...inbound, protocol: 1, sourcePort: 0, destinationPort: 443 }).outcome.destination.portOffset, 0);
});

test('decision 3: an untranslated packet for an address of the firewall is self', () => {
  assert.deepEqual(run(firewall(), packet('lan', '10.1.10.5', '10.1.20.1')), {
    outcome: { kind: 'self', egress: null, nextHop: null, destination: same, source: '' }, egressReason: null, rule: null, dnat: null, snat: null,
  });
});

test('decision 4: longest prefix, then lowest preference', () => {
  const box = firewall({ routes: [
    route('0.0.0.0/0', 'wan', '203.0.113.1'), route('198.51.100.0/24', 'dmz', '10.1.20.254', 20),
    route('198.51.100.0/24', 'lan', '10.1.10.254', 10), route('192.0.2.0/24', 'drop'),
  ] });
  assert.deepEqual(run(box, packet('wan', '203.0.113.5', '198.51.100.7')).outcome, forward('lan', '10.1.10.254'));
  assert.deepEqual(run(box, packet('lan', '10.1.10.5', '10.1.20.9')).outcome, forward('dmz'));
  assert.deepEqual(run(box, packet('lan', '10.1.10.5', '192.0.2.9')), { outcome: dropped, egressReason: null, rule: null, dnat: null, snat: null });
  assert.deepEqual(run(firewall({ routes: [] }), outbound).outcome, dropped);
});

test('decision 4: ties, steering and learned routes leave the egress to the packet; forcesOut does not', () => {
  const tie = firewall({ routes: [route('0.0.0.0/0', 'wan', '203.0.113.1'), route('0.0.0.0/0', 'dmz', '10.1.20.254')] });
  assert.deepEqual(run(tie, { ...outbound, egress: 2 }), { outcome: forward('dmz'), egressReason: 'tie over 0 203.0.113.1,2 10.1.20.254', rule: 'all', dnat: null, snat: null });
  const twoHops = firewall({ routes: [route('0.0.0.0/0', 'wan', '203.0.113.4'), route('0.0.0.0/0', 'wan', '203.0.113.1')] });
  assert.deepEqual(run(twoHops, outbound).outcome, forward('wan', '203.0.113.1,203.0.113.4'));
  const learns = firewall({ learnsRoutes: { yes: true, why: 'bgp' } });
  assert.equal(run(learns, outbound).egressReason, 'learned over 0 203.0.113.1 /0 srx 1');
  assert.equal(run(learns, packet('lan', '10.1.10.5', '10.1.20.9')).egressReason, null);
  const steers = firewall({ steersTraffic: { yes: true, why: 'sdwan', key: 'x', lines: [1] } });
  assert.equal(run(steers, packet('lan', '10.1.10.5', '10.1.20.9', { egress: 2 })).egressReason, 'steering x over 2 -');
  const forced = firewall({ dnat: [dnatRule('one', { forcesOut: 'lan' })] });
  assert.deepEqual(run(forced, inbound).outcome, forward('lan', null, { destination: toServer }));
});

test('decision 4: a disabled link neither receives nor sends', () => {
  const box = firewall({ links: [link('wan', '203.0.113.2/29'), link('lan', '10.1.10.1/24'), link('dmz', '10.1.20.1/24', { enabled: false })] });
  assert.deepEqual(run(box, packet('dmz', '10.1.20.5', '198.51.100.7')).outcome, dropped);
  assert.deepEqual(run(box, packet('lan', '10.1.10.5', '10.1.20.9')).outcome, forward('wan', '203.0.113.1'));
  const steers = firewall({ links: box.links, steersTraffic: { yes: true, why: 'pbr', key: 'x', lines: [1] } });
  assert.deepEqual(run(steers, { ...outbound, egress: 2 }).outcome, dropped);
});

test('decision 5: leaving by the ingress link is same-link', () => {
  assert.equal(run(firewall(), packet('wan', '203.0.113.5', '198.51.100.7')).outcome.kind, 'same-link');
});

test('decision 6: first match in every stage, then otherwise, and unread rules follow their variables', () => {
  const allow = { rules: [rule('in')], otherwise: [{ in: 'any', out: 'any', action: 'drop' }] };
  const second = { rules: [rule('block', { out: ['wan'], action: 'drop' })], otherwise: [{ in: ['lan'], out: 'any', action: 'permit' }, { in: 'any', out: 'any', action: 'drop' }] };
  const box = firewall({ stages: [allow, second] });
  assert.deepEqual([run(box, outbound).outcome.kind, run(box, outbound).rule], ['drop', 'block']);
  assert.deepEqual([run(box, packet('lan', '10.1.10.5', '10.1.20.9')).outcome.kind, run(box, packet('lan', '10.1.10.5', '10.1.20.9')).rule], ['forward', 'in']);

  const odd = firewall({ rules: [rule('odd', { in: ['dmz'], action: 'drop', unread: [unreadLine] })] });
  assert.equal(run(odd, outbound).rule, null);
  assert.equal(run(odd, { ...outbound, ...unreadOn(odd, odd.stages[0].rules[0], 'match') }).outcome.kind, 'drop');
  assert.equal(run(odd, { ...outbound, ...unreadOn(odd, odd.stages[0].rules[0], 'match', 'action') }).outcome.kind, 'forward');
});

test('decision 6: negation, service terms, ICMP, rule conditions and families', () => {
  const allows = (extra, each = outbound) => run(firewall({ rules: [rule('r', { match: match(extra) })] }), each).outcome.kind === 'forward';
  const fqdn = condition('fqdn:a');
  const notThese = { source: addresses('10.1.10.5', { negated: true, conditions: [fqdn] }) };
  assert.equal(allows(notThese), false);
  assert.equal(allows(notThese, { ...outbound, source: ip('10.1.10.6') }), true);
  assert.equal(allows(notThese, { ...outbound, source: ip('10.1.10.6'), ...on('source fqdn:a') }), false);

  const services = (terms, extra = {}) => ({ services: { terms, conditions: [], negated: false, ...extra } });
  const https = { protocol: 6, sourcePorts: null, destinationPorts: [443, 443], icmp: null };
  assert.equal(allows(services([https])), true);
  assert.equal(allows(services([https], { negated: true })), false);
  assert.equal(allows(services([{ ...https, sourcePorts: [1, 1023] }])), false);
  assert.equal(allows(services([], { conditions: [condition('app:ssl')] }), { ...outbound, ...on('rule app:ssl') }), true);
  const echo = { protocol: 1, sourcePorts: null, destinationPorts: null, icmp: { type: 8, code: null } };
  const ping = { ...outbound, protocol: 1, sourcePort: 0, destinationPort: 8 * 256 + 3 };
  assert.equal(allows(services([echo]), ping), true);
  assert.equal(allows(services([{ ...echo, icmp: { type: 8, code: 0 } }]), ping), false);

  const lists = { conditions: [[condition('user:a'), condition('user:b')], [condition('schedule:x', false)]] };
  assert.equal(allows(lists, { ...outbound, ...on('rule user:b') }), false);
  assert.equal(allows(lists, { ...outbound, ...on('rule user:b', 'left! rule schedule:x') }), true);
  assert.equal(allows({ families: [6] }), false);
});

test('decision 6: destination view, its condition place, and Match.dnat', () => {
  const fqdn = condition('fqdn:web');
  const box = (extra) => firewall({ dnat: [dnatRule('one')], rules: [rule('r', { match: match(extra) })] });
  const kind = (extra, each = inbound) => run(box(extra), each).outcome.kind;
  const byName = { ranges: [], conditions: [fqdn], negated: false };
  assert.equal(kind({ destination: byName }, { ...inbound, ...on('destination fqdn:web') }), 'drop');
  assert.equal(kind({ destination: byName }, { ...inbound, ...on('translated destination fqdn:web') }), 'forward');
  assert.equal(kind({ destination: byName, destinationView: 'original' }, { ...inbound, ...on('destination fqdn:web') }), 'forward');
  assert.equal(run(box({ destination: byName }), { ...outbound, ...on('destination fqdn:web') }).outcome.kind, 'forward');
  assert.equal(kind({ destination: addresses('10.1.20.10') }), 'forward');
  assert.equal(kind({ destination: addresses('10.1.20.10'), destinationView: 'original' }), 'drop');
  assert.equal(kind({ dnat: ['one'] }), 'forward');
  assert.equal(kind({ dnat: 'none' }), 'drop');
  assert.equal(run(box({ dnat: ['one'] }), outbound).outcome.kind, 'drop');
  assert.equal(run(box({ dnat: 'none' }), outbound).outcome.kind, 'forward');
});

test('decision 7: the rule translation comes first, then the first snat rule', () => {
  const pool = { kind: 'pool', ranges: [range('192.0.2.8/30')], map: [] };
  const egress = snatRule('iface', { kind: 'egress-address' });
  assert.deepEqual(run(firewall({ snat: [egress] }), outbound), { outcome: forward('wan', '203.0.113.1', { source: '203.0.113.2' }), egressReason: null, rule: 'all', dnat: null, snat: 'iface' });
  const own = run(firewall({ rules: [rule('r', { snat: pool })], snat: [egress] }), outbound);
  assert.deepEqual([own.outcome.source, own.snat], ['192.0.2.8/30', null]);
  assert.equal(run(firewall({ snat: [snatRule('keep', { kind: 'none' }), egress] }), outbound).outcome.source, '');
  const mapped = (to) => snatRule('one', { kind: 'mapped', map: [piece('10.1.10.5', to)] });
  assert.equal(run(firewall({ snat: [mapped('203.0.113.4')] }), outbound).outcome.source, '203.0.113.4');
  assert.equal(run(firewall({ snat: [mapped('10.1.10.5')] }), outbound).outcome.source, '');
  const dhcp = [link('wan', null, { dynamicAddress: true }), link('lan', '10.1.10.1/24'), link('dmz', '10.1.20.1/24')];
  assert.equal(run(firewall({ links: dhcp, snat: [egress] }), outbound).outcome.source, 'dynamic address of 0');
});

test('decision 7: an original out view looks at the route before translation', () => {
  const pool = { kind: 'pool', ranges: [range('192.0.2.9')] };
  const by = (outView) => firewall({ dnat: [dnatRule('one', { in: 'any' })], snat: [snatRule('s', pool, { outView })] });
  const fromLan = packet('lan', '10.1.10.5', '203.0.113.3');
  assert.equal(run(by('original'), fromLan).outcome.source, '192.0.2.9');
  assert.equal(run(by('final'), fromLan).outcome.source, '');
});

test('an unknown egress carries what the static routes say below it', () => {
  const steers = { yes: true, why: 'pbr', key: 'x', lines: [1] };
  const reason = (extra, each = outbound) => run(firewall(extra), each).egressReason;
  const learns = { learnsRoutes: { yes: true, why: 'bgp' } };
  assert.equal(reason({ ...learns, routes: [route('198.51.100.0/24', 'drop')] }), 'learned over drop /24 srx 1');
  assert.equal(reason({ ...learns, routes: [] }), 'learned over no route');
  assert.equal(reason({ ...learns, routes: [route('198.51.100.0/24', 'dmz', '10.1.20.254'), route('0.0.0.0/0', 'wan', '203.0.113.1')] }), 'learned over 2 10.1.20.254 /24 srx 1');
  assert.equal(reason({ steersTraffic: steers }), 'steering x over 0 203.0.113.1');
  assert.equal(reason({ ...learns, steersTraffic: steers }), 'steering x learned over 0 203.0.113.1 /0 srx 1');
  assert.equal(reason({ steersTraffic: { ...steers, key: '' } }), 'steering left! over 0 203.0.113.1');
  assert.equal(reason({ routes: [route('198.51.100.0/24', 'drop'), route('198.51.100.0/24', 'dmz')] }), 'tie over 2 -,drop');
  // A packet that never gets to a lookup has no reason.
  assert.equal(reason({ steersTraffic: steers }, packet('lan', '10.1.10.5', '10.1.20.1')), null);
});

test('the unknown link of the untranslated destination is a variable, not packet.egress', () => {
  const box = firewall({ learnsRoutes: { yes: true, why: 'ospf' }, dnat: [dnatRule('one', { in: 'any', originalOut: ['wan'], match: match({ destinationView: 'original' }), map: [piece('198.51.100.7', '10.1.20.10')] })] });
  const without = run(box, { ...outbound, egress: 0 });
  assert.deepEqual([without.dnat, without.egressReason], [null, 'learned over 0 203.0.113.1 /0 srx 1']);
  const withIt = run(box, { ...outbound, ...on(originalEgress('learned over 0 203.0.113.1 /0 srx 1', 0)) });
  assert.deepEqual([withIt.dnat, withIt.outcome.egress, withIt.egressReason], ['one', 2, null]);
  assert.equal(run(box, { ...outbound, ...on(originalEgress('learned over 0 203.0.113.1 /0 srx 1', 2)) }).dnat, null);
});

test('an unread variable is shared only by the same whole rule', () => {
  const shared = { ...unreadLine, shared: true };
  const box = (source) => firewall({ rules: [rule('odd', { match: match({ source: addresses(source) }), unread: [shared] })] });
  const narrow = box('10.1.10.0/24');
  const each = { ...outbound, ...unreadOn(narrow, narrow.stages[0].rules[0], 'match', 'action') };
  assert.equal(run(narrow, each).outcome.kind, 'forward');
  assert.equal(run(box('10.0.0.0/8'), each).outcome.kind, 'drop');
});
