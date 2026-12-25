import test from 'node:test';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { parseIp, parsePrefix, rangeOf } from '../src/ip.js';
import { anyMatch, anyService, checkModel, newFirewall, outcomeKey } from '../src/model.js';

// Traffic that leaves by the link it came in on is not compared, so against a drop it is the same.
const compared = (outcome) => (outcome.kind === 'same-link' ? 'drop' : outcomeKey(outcome));
import { alignSources, compareFirewalls, testHooks } from '../src/compare.js';
import { pairLinks } from '../src/links.js';
import { readConfig } from '../src/readers/index.js';
import { toText } from '../src/report.js';
import { outcomeOf } from '../src/oracle.js';
import { createSets } from '../src/sets.js';

const ip = (text) => parseIp(text).value;
const range = (text) => rangeOf(parsePrefix(text));
const piece = (from, to) => ({ low: ip(from), high: ip(from), toLow: ip(to) });
const addresses = (text, extra = {}) => ({ ranges: [range(text)], conditions: [], negated: false, ...extra });
const condition = (key, shared = true, assumption = false) => ({ key, label: key, shared, assumption, lines: [1] });
const unreadLine = (shared) => ({ line: 9, text: 'set odd', key: 'set odd', shared });
const link = (name, address, extra = {}) => ({
  name, zone: name, kind: 'port', addresses: address ? [parsePrefix(address)] : [], dynamicAddress: false, enabled: true, lines: [1], ...extra,
});
const route = (prefix, out, nextHop = null, preference = 1) => ({ family: 4, prefix: parsePrefix(prefix), out, nextHop, preference, lines: [1] });
const match = (extra = {}) => ({ ...anyMatch(), destinationView: 'translated', ...extra });
const tcp = (from, to = from) => ({ terms: [{ protocol: 6, sourcePorts: null, destinationPorts: [from, to], icmp: null }], conditions: [], negated: false });
const rule = (name, extra = {}) => ({ name, lines: [5], in: 'any', out: 'any', match: match(), action: 'permit', snat: null, unread: [], ...extra });
const web = (extra = {}, ruleExtra = {}) => rule('web', { in: ['lan'], out: ['wan'], match: match({ services: tcp(443), ...extra }), ...ruleExtra });
const dnatRule = (name, to = '10.1.20.10', extra = {}) => ({
  name, lines: [7], in: ['wan'], originalOut: 'any', match: match({ destinationView: 'original', destination: addresses('203.0.113.3') }),
  family: 4, map: [piece('203.0.113.3', to)], ports: [], forcesOut: null, unread: [], ...extra,
});
const snatRule = (name, to, extra = {}) => ({
  name, lines: [8], in: ['lan'], out: ['wan'], outView: 'final', match: match(), to: { ranges: [], map: [], ...to }, unread: [], ...extra,
});
const LINKS = () => [link('wan', '203.0.113.2/29'), link('lan', '10.1.10.1/24'), link('dmz', '10.1.20.1/24')];
const firewall = ({ rules = [web()], links = LINKS(), vendor = 'srx', otherwise = [{ in: 'any', out: 'any', action: 'drop' }], ...extra } = {}) => checkModel({
  ...newFirewall(vendor), links, routes: [route('0.0.0.0/0', 'wan', '203.0.113.1')], stages: [{ rules, otherwise }], ...extra,
});
const compare = (left, right, options) => compareFirewalls(firewall(left), firewall(right), options);
const ipv4 = (report) => report.differences.filter((each) => each.ipVersion === 4);
const summary = (report) => ipv4(report).map((each) => `${each.kind} ${each.cause} ${each.services.join(',')}`);
const bgp = { learnsRoutes: { yes: true, why: 'bgp', key: 'bgp' } };
const steers = (key) => ({ steersTraffic: { yes: true, why: 'sd-wan', key, lines: [1] } });

test('identical firewalls are the same', () => {
  const report = compare({}, {});
  assert.equal(report.verdict, 'same');
  assert.equal(report.headline, 'These two firewalls treat every packet the same, for the traffic compared.');
  assert.deepEqual([report.differences, report.unsure, report.blockers, report.assumptions], [[], [], [], []]);
  assert.ok(report.checked >= 2000);
});

test('a rule that is gone closes traffic, and says who, where, which service and which rule', () => {
  const report = compare({}, { rules: [] });
  assert.equal(report.verdict, 'different');
  assert.equal(report.headline, 'These two firewalls do not treat every packet the same: 1 difference.');
  const [difference] = report.differences;
  assert.deepEqual(summary(report), ['closed policy tcp 443']);
  assert.deepEqual([difference.from, difference.to, difference.sources, difference.exact], [['lan'], ['wan'], ['any'], true]);
  assert.deepEqual(difference.left, { result: 'allowed by web', rule: 'web', ruleIndex: 0, ruleIndexes: [0], lines: [5] });
  assert.deepEqual(difference.right, { result: 'dropped, no rule matches', rule: null, ruleIndex: null, ruleIndexes: [], lines: [] });
  assert.equal(difference.unlikelySource, false);
  assert.deepEqual([difference.example.protocol, difference.example.destination, difference.example.destinationPort, difference.example.to], ['tcp', '198.51.100.7', 443, 'wan']);
  assert.match(difference.example.source, /^10\.1\.10\./);
  assert.match(difference.text, /^Hosts on lan can no longer reach .* on wan by tcp 443\.$/);
});

test('a wider port range opens traffic', () => {
  assert.deepEqual(summary(compare({}, { rules: [web({ services: tcp(443, 444) })] })), ['opened policy tcp 444']);
});

test('a new next hop is a change of route', () => {
  const report = compare({}, { routes: [route('0.0.0.0/0', 'wan', '203.0.113.4')] });
  assert.equal(report.verdict, 'different');
  assert.deepEqual(summary(report), ['changed route tcp 443']);
  assert.equal(report.differences[0].right.result, 'allowed by web, leaves by wan via 203.0.113.4');
});

test('a new WAN address is one source NAT difference, however many rules it touches', () => {
  const rules = [web(), rule('dns', { in: ['lan'], out: ['wan'], match: match({ services: tcp(53) }) })];
  const snat = [snatRule('out', { kind: 'egress-address' })];
  const report = compare({ rules, snat }, { rules, snat, links: [link('wan', '203.0.113.6/29'), ...LINKS().slice(1)] });
  const changed = ipv4(report).filter((each) => each.cause === 'source-nat');
  assert.equal(changed.length, 1);
  assert.deepEqual([changed[0].kind, changed[0].count, changed[0].left.ruleIndexes], ['changed', 2, [0, 1]]);
  assert.equal(changed[0].right.result, 'allowed by web, source becomes 203.0.113.6');
});

test('an address only one side owns is a change, one line per address', () => {
  const report = compare({}, { links: [link('wan', '203.0.113.6/29'), ...LINKS().slice(1)] });
  const own = ipv4(report).filter((each) => each.cause === 'own-address');
  assert.deepEqual(own.map((each) => each.destinations).sort(), [['203.0.113.2'], ['203.0.113.6']]);
  assert.ok(own.every((each) => each.kind === 'changed'));
});

test('a new destination NAT target is found', () => {
  const rules = [rule('in', { in: ['wan'], out: ['dmz'], match: match({ services: tcp(443) }) })];
  const report = compare({ rules, dnat: [dnatRule('pub')] }, { rules, dnat: [dnatRule('pub', '10.1.20.20')] });
  assert.deepEqual(summary(report), ['changed destination-nat tcp 443']);
  assert.equal(report.differences[0].right.result, 'allowed by in, destination becomes 10.1.20.20');
});

test('one-to-one source NAT equals a single address for the one source it covers', () => {
  const rules = [web({ source: addresses('10.1.10.5') })];
  const mapped = [snatRule('one', { kind: 'mapped', map: [piece('10.1.10.5', '203.0.113.4')] })];
  const pool = [snatRule('one', { kind: 'pool', ranges: [range('203.0.113.4')] })];
  assert.equal(compare({ rules, snat: mapped }, { rules, snat: pool }).verdict, 'same');
});

test('alignSources gives an offset the text of the single address it reaches', () => {
  const sets = createSets({ family: 4 });
  const whole = sets.range('source', ip('10.0.0.0'), ip('10.0.0.255'));
  const offset = ip('203.0.113.0') - ip('10.0.0.0');
  const pieces = alignSources(sets, 4, [{ set: whole, outcome: { source: `+${offset}` } }], [ip('203.0.113.9'), ip('192.0.2.1')]);
  assert.deepEqual(pieces.map((each) => each.outcome.source), ['203.0.113.9', `+${offset}`]);
  assert.equal(pieces[0].set, sets.range('source', ip('10.0.0.9'), ip('10.0.0.9')));
  assert.equal(pieces[1].set, sets.minus(whole, pieces[0].set));
});

test('a shared condition stays the same, a one-sided one cannot be told', () => {
  const byName = (shared) => [web({ conditions: [[condition('app:ssl', shared)]] })];
  assert.equal(compare({ rules: byName(true) }, { rules: byName(true) }).verdict, 'same');
  const report = compare({ rules: byName(false) }, { rules: byName(false) });
  assert.equal(report.verdict, 'cannot-tell');
  assert.match(report.headline, /^Cannot tell whether these two firewalls are the same: /);
  const unsure = report.unsure.find((each) => each.ipVersion === 4);
  assert.deepEqual(unsure.why, ['app:ssl (old config only)', 'app:ssl (new config only)']);
  assert.match(unsure.left.result, /^depends on app:ssl/);
  assert.equal(unsure.left.rule, 'web');
});

test('a condition on one side only cannot be told, and a port it does not touch is not named', () => {
  const report = compare({}, { rules: [web({ conditions: [[condition('user:staff')]] })] });
  assert.equal(report.verdict, 'cannot-tell');
  assert.deepEqual(report.differences, []);
  assert.deepEqual(report.unsure[0].why, ['user:staff (new config only)']);
  assert.equal(report.unsure[0].right.result, 'depends on user:staff');
});

test('false same: a condition on the destination is another question after destination NAT', () => {
  const named = { ranges: [], conditions: [condition('fqdn:web')], negated: false };
  const rules = (view) => [rule('in', { in: ['wan'], out: ['dmz'], match: match({ destination: named, destinationView: view }) })];
  const dnat = [dnatRule('pub')];
  assert.notEqual(compare({ rules: rules('translated'), dnat }, { rules: rules('original'), dnat }).verdict, 'same');
});

test('false same: a link without a partner that only "any" rules cover', () => {
  const links = [...LINKS(), link('guest', '10.1.30.1/24')];
  const rules = [rule('all')];
  const report = compare({ links, rules }, { rules });
  assert.notEqual(report.verdict, 'same');
  assert.ok(report.blockers.includes('link guest of the old config has no partner in the other config'));
});

test('a link marked as gone does not block, and its rules are named', () => {
  const links = [...LINKS(), link('guest', '10.1.30.1/24')];
  const report = compare({ links, rules: [web(), rule('guests', { in: ['guest'], out: ['wan'] })] }, {}, { mapText: 'guest = none' });
  assert.deepEqual(report.blockers, []);
  assert.ok(report.notCompared.some((each) => each.side === 'left' && /guest, which is marked as gone.*guests/.test(each.what)));
});

test('false same: nothing paired compares no traffic', () => {
  const report = compare({}, {}, { mapText: 'wan = none\nlan = none\ndmz = none' });
  assert.equal(report.verdict, 'cannot-tell');
  assert.match(report.headline, /no traffic was compared/);
});

test('a difference that happens only when a condition applies says so, and is not exact', () => {
  const nights = [[condition('schedule:nights')]];
  const report = compare({}, { rules: [web({ conditions: nights })], routes: [route('0.0.0.0/0', 'wan', '203.0.113.4')] });
  assert.equal(report.verdict, 'different');
  const line = (kind) => ipv4(report).find((each) => each.kind === kind);
  assert.equal(line('closed').exact, false);
  assert.match(line('closed').text, /^Some hosts on lan can no longer reach .* by tcp 443, when schedule:nights \(new config only\) does not apply\.$/);
  assert.equal(line('changed').exact, false);
  assert.match(line('changed').text, /by tcp 443 is handled differently, when schedule:nights \(new config only\) applies: before, /);
});

test('the headline of a cannot-tell names the first reason', () => {
  assert.match(compare({}, steers('a')).headline, /^Cannot tell whether these two firewalls are the same: the new side steers traffic \(\d+ things?\)\.$/);
});

test('the headline says both what cannot be settled and what blocks', () => {
  const report = compare({}, { rules: [web({ conditions: [[condition('user:staff')]] })] }, { mapText: 'nonsense' });
  assert.equal(report.headline, 'Cannot tell whether these two firewalls are the same: user:staff (new config only) (1 thing); line 1 of the link map is not `old = new`.');
});

test('one side forwards and the other never can: opened, although the egress is unknown', () => {
  const owning = { links: [link('wan', '203.0.113.6/29'), ...LINKS().slice(1)], rules: [rule('all')] };
  const report = compare(owning, { ...steers('a'), rules: [rule('all')] });
  assert.ok(ipv4(report).some((each) => each.cause === 'own-address' && each.destinations.join() === '203.0.113.6'));
});

test('a line of the link map that cannot be followed blocks', () => {
  assert.equal(compare({}, {}, { mapText: 'nonsense' }).verdict, 'cannot-tell');
  assert.equal(compare({}, {}, { mapText: 'nothing = wan' }).verdict, 'cannot-tell');
});

test('learned routes on both sides: the egress is part of the packet', () => {
  assert.equal(compare(bgp, bgp).verdict, 'same');
  const report = compare(bgp, { ...bgp, rules: [] });
  assert.equal(report.verdict, 'different');
  assert.match(ipv4(report)[0].text, /if it leaves by wan,/);
});

test('false same: the static routes below learned ones differ', () => {
  const report = compare(bgp, { ...bgp, routes: [route('0.0.0.0/0', 'wan', '203.0.113.4')] });
  assert.equal(report.verdict, 'cannot-tell');
  assert.ok(report.unsure[0].why.includes('the static routes below the learned ones differ'));
});

// What decides whether a learned route beats a static one must be part of the comparison.
const notProven = (left, right) => {
  const report = compare(left, right);
  assert.equal(report.verdict, 'cannot-tell');
  assert.ok(report.unsure.length > 0);
  return report;
};
const via = (...routes) => ({ ...bgp, routes });
const uplink = route('0.0.0.0/0', 'wan', '203.0.113.1');

test('false same: a more specific static route below learned ones is removed', () => {
  notProven(via(uplink, route('10.5.0.0/16', 'wan', '203.0.113.1')), via(uplink));
});

test('false same: the distance of a static route below learned ones changes', () => {
  notProven(via(uplink), via(route('0.0.0.0/0', 'wan', '203.0.113.1', 250)));
});

test('false same: a discard route appears where there was no route', () => {
  const some = route('198.51.100.0/24', 'wan', '203.0.113.1');
  notProven(via(some), via(some, route('10.0.0.0/8', 'drop')));
});

test('false same: both sides steer alike and only one learns routes', () => {
  const report = notProven({ ...steers('a'), ...bgp }, steers('a'));
  assert.ok(report.unsure[0].why.includes('routes are learned on one side only'));
});

test('false same: the review case through real SRX config text', () => {
  const office = readFileSync(new URL('./samples/office.srx.set', import.meta.url), 'utf8');
  const old = `${office}
set protocols bgp group up type external
set protocols bgp group up peer-as 65001
set protocols bgp group up neighbor 203.0.113.1
`;
  const report = compareFirewalls(readConfig(old), readConfig(`${old}set routing-options static route 0.0.0.0/0 preference 250\n`));
  assert.equal(report.verdict, 'cannot-tell');
  assert.ok(report.unsure.some((each) => each.why.includes('the static routes below the learned ones differ')));
});

const sample = (name) => readFileSync(new URL(`./samples/office.${name}`, import.meta.url), 'utf8');
const srxBgp = 'set protocols bgp group up type external\nset protocols bgp group up peer-as 65001\nset protocols bgp group up neighbor 203.0.113.1\n';
const ofText = (old, fresh) => compareFirewalls(readConfig(old), readConfig(fresh));
const belowDiffers = (report) => report.unsure.some((each) => each.why.includes('the static routes below the learned ones differ'));

test('an SRX config with BGP is "same" as itself', () => {
  const report = ofText(sample('srx.set') + srxBgp, sample('srx.set') + srxBgp);
  assert.deepEqual([report.verdict, report.assumptions], ['same', []]);
});

test('false same: only the priority of a static route below BGP differs', () => {
  const config = (priority) => `${sample('fortigate.conf')}
config router bgp
    set as 65000
    config neighbor
        edit "203.0.113.1"
            set remote-as 65001
        next
    end
end
config router static
    edit 9
        set dst 10.50.0.0 255.255.0.0
        set gateway 203.0.113.1
        set device "wan1"
        set distance 20
        set priority ${priority}
    next
end
`;
  const report = ofText(config(1), config(100));
  assert.equal(report.verdict, 'cannot-tell');
  assert.ok(belowDiffers(report));
});

test('a static route below a leased route keeps its vendor\'s own rank', () => {
  const srx = `${sample('srx.set')}set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type statefull\n`;
  const fortigate = sample('fortigate.conf').replace('set ip6-address 2001:db8:ffff::2/64', 'set ip6-address 2001:db8:ffff::2/64\n            set ip6-mode dhcp');
  assert.ok(belowDiffers(ofText(srx, fortigate)));
});

test('an internal error never shows a steering or learned-routes key', () => {
  testHooks.answer = (answer) => ({ ...answer, unknown: { left: new Map(), right: new Map() } });
  try {
    assert.throws(() => compare({ ...steers('secret-in-a-key'), ...bgp }, {}), (error) => /internal error/.test(error.message)
      && /(left|right) side/.test(error.message) && !error.message.includes('secret-in-a-key'));
  } finally {
    delete testHooks.answer;
  }
});

test('the self-check catches a wrong answer where the two sides have unrelated egresses', () => {
  testHooks.answer = (answer, sets) => ({ ...answer, maybe: sets.and(answer.maybe, answer.together) });
  try {
    assert.throws(() => compare({}, steers('a')), /the difference set does not match the outcomes/);
  } finally {
    delete testHooks.answer;
  }
});

test('nothing but traffic to a link marked gone: the sentence speaks of compared links', () => {
  const report = compare({}, { rules: [] }, { mapText: 'wan = none' });
  assert.ok(!report.headline.includes('between the links'));
  assert.ok(!report.blockers.some((each) => each.includes('between the links')));
});

// ---- A link that does not carry an IP version ----

const ports = (carries) => ({
  rules: [rule('all')],
  links: LINKS().map((each, i) => ({ ...each, addresses: [...each.addresses, parsePrefix(`2001:db8:${i}::1/64`)], ...(each.name === 'lan' ? { carries } : {}) })),
});
const sixes = (report) => report.differences.filter((each) => each.ipVersion === 6);

test('a packet of a version the ingress link does not carry is dropped, before destination NAT', () => {
  const report = compare(ports(undefined), ports({ 6: false }));
  assert.equal(report.verdict, 'different');
  assert.deepEqual(ipv4(report), []);
  assert.ok(sixes(report).length > 0);
  assert.ok(sixes(report).every((each) => each.right.result === 'dropped, the interface does not carry IPv6' && each.from.join() === 'lan'));
  assert.equal(compare(ports({ 6: false }), ports({ 6: false })).verdict, 'same');
});

test('carries null is a condition, shared within one vendor only', () => {
  assert.equal(compare(ports({ 6: null }), ports({ 6: null })).verdict, 'same');
  const unsure = compare(ports({ 6: null }), { ...ports({ 6: null }), vendor: 'asa' });
  assert.equal(unsure.verdict, 'cannot-tell');
  assert.ok(unsure.unsure.length > 0);
  assert.equal(compare(ports({ 6: null }), ports({ 6: true })).verdict, 'cannot-tell');
});

test('false same: routes are learned on one side only', () => {
  const report = compare({}, bgp);
  assert.notEqual(report.verdict, 'same');
  assert.ok(report.unsure.some((each) => each.why.includes('routes are learned on one side only')));
});

test('routes learned on one side cannot make a forward certainly different: the learned route may be the same', () => {
  const report = compare({}, bgp);
  assert.deepEqual([report.verdict, report.differences], ['cannot-tell', []]);
});

test('false same: traffic steering on one side, or with different text', () => {
  assert.equal(compare(steers('a'), steers('a')).verdict, 'same');
  const oneSide = compare({}, steers('a'));
  assert.notEqual(oneSide.verdict, 'same');
  assert.ok(oneSide.unsure.some((each) => each.why.includes('the new side steers traffic')));
  const different = compare(steers('a'), steers('b'));
  assert.equal(different.verdict, 'cannot-tell');
  assert.ok(different.unsure[0].why.includes('the two sides steer traffic differently'));
  assert.equal(compare(steers(''), steers('')).verdict, 'cannot-tell');
});

test('an unknown egress on one side: different only when no outcome is possible on both', () => {
  // The new side may send it back where it came from, which counts as a drop, so this cannot be told.
  assert.equal(compare({ rules: [] }, steers('a')).verdict, 'cannot-tell');
  // Delivered to the firewall itself on the old side, never on the new one.
  const owning = { links: [link('wan', '203.0.113.6/29'), ...LINKS().slice(1)] };
  assert.equal(compare(owning, steers('a')).verdict, 'different');
});

test('false same: a new or different unread rule', () => {
  const odd = (shared, extra = {}) => [rule('odd', { action: 'drop', unread: [unreadLine(shared)], ...extra }), web()];
  assert.equal(compare({ rules: odd(true) }, { rules: odd(true) }).verdict, 'same');
  assert.equal(compare({ rules: odd(false) }, { rules: odd(false) }).verdict, 'cannot-tell');
  assert.equal(compare({}, { rules: odd(true) }).verdict, 'cannot-tell');
  assert.equal(compare({ rules: odd(true) }, { rules: odd(true, { in: ['lan'] }) }).verdict, 'cannot-tell');
});

test('false same: an unread NAT rule that the sets cannot see', () => {
  const dnat = [dnatRule('odd', '10.1.20.10', { map: [], unread: [unreadLine(false)] })];
  const report = compare({ dnat }, { dnat });
  assert.equal(report.verdict, 'cannot-tell');
  assert.match(report.blockers[0], /^NAT rule odd of the old config was not fully understood/);
  const shared = [snatRule('odd', { kind: 'none' }, { unread: [unreadLine(true)] })];
  assert.equal(compare({ snat: shared }, { snat: shared }).verdict, 'same');
  assert.equal(compare({}, { snat: shared }).verdict, 'cannot-tell');
});

test('statements outside rules block unless both sides hold the same one', () => {
  const lines = (shared) => ({ notUnderstood: [{ ...unreadLine(shared), scope: 'policy' }] });
  assert.equal(compare(lines(true), lines(true)).verdict, 'same');
  assert.equal(compare(lines(false), lines(false)).verdict, 'cannot-tell');
  assert.equal(compare({}, lines(true)).verdict, 'cannot-tell');
});

test('false same: an equal unknown statement does not cancel once anything else differs', () => {
  // A route into another routing table that no reader can use: neither model has it.
  const other = { notUnderstood: [{ line: 4, text: 'set routing-options static route 198.51.100.0/24 next-table x.inet.0', key: 'next-table', shared: true, scope: 'routes' }] };
  const half = (name, source) => web({ source: addresses(source) }, { name });
  const whole = { ...other, rules: [half('all', '10.1.10.0/24')] };
  assert.equal(compare(whole, whole).verdict, 'same');
  const report = compare(whole, { ...other, rules: [half('low', '10.1.10.0/25'), half('high', '10.1.10.128/25')] });
  assert.equal(report.verdict, 'cannot-tell');
  assert.deepEqual(report.blockers, ['set routing-options static route 198.51.100.0/24 next-table x.inet.0 (line 4) is the same on both sides, but this tool cannot tell whether it affects the parts that differ']);
  const odd = [snatRule('odd', { kind: 'none' }, { unread: [unreadLine(true)] })];
  assert.equal(compare({ snat: odd }, { snat: odd, rules: [web(), rule('more', { action: 'drop' })] }).verdict, 'cannot-tell');
  // Names and line numbers are display text.
  assert.equal(compare(whole, { ...other, rules: [{ ...half('renamed', '10.1.10.0/24'), lines: [99] }] }).verdict, 'same');
});

test('nothing passes on either side: there was nothing to compare, and that is not "same"', () => {
  const report = compare({ rules: [] }, { rules: [] });
  assert.equal(report.verdict, 'cannot-tell');
  const sentence = 'No traffic passes between the compared links of this routing table on either side, so there was nothing to compare';
  assert.equal(report.headline, `${sentence}.`);
  assert.deepEqual(report.blockers, [sentence]);
  const one = { links: [link('lan', '10.1.10.1/24')], rules: [rule('all')], routes: [] };
  assert.equal(compare(one, one).verdict, 'cannot-tell');
  assert.match(compare({ rules: [] }, { rules: [] }, { contexts: true }).headline, /Traffic between routing tables is not compared in this version\.$/);
  assert.equal(compare({}, {}).verdict, 'same');
});

test('a same-vendor result that is not "different" points at the changed lines, never at their text', () => {
  const texts = { left: 'set a\n  set secret hunter2\nset b\nset b\n', right: 'set a\r\nset b\r\n\r\nset   secret  other\r\n' };
  const report = compare({}, {}, { texts });
  assert.deepEqual(report.changedLines, { left: [2, 4], right: [4] });
  assert.ok(!JSON.stringify(report).includes('hunter2'));
  const long = { left: Array.from({ length: 80 }, (_, i) => `x${i}`).join('\n'), right: '' };
  assert.equal(compare({}, {}, { texts: long }).changedLines.left.length, 50);
  assert.equal(compare({}, { rules: [] }, { texts }).changedLines, null);
  assert.equal(compare({}, { vendor: 'asa' }, { texts }).changedLines, null);
  assert.equal(compare({}, {}).changedLines, null);
});

test('"different" says in the headline how many statements were not understood', () => {
  const lines = { notUnderstood: [{ ...unreadLine(true), scope: 'policy' }] };
  assert.match(compare(lines, { ...lines, rules: [] }).headline, /: 1 difference; 2 statements were not understood\.$/);
});

test('notUnderstood lists the unread entries of rules too, each once, left first and by line', () => {
  const entry = (line, text) => ({ line, text, key: text, shared: false });
  const left = {
    rules: [rule('ssh', { match: match({ services: tcp(22) }) }), web({}, { unread: [entry(30, 'set in-rule')] })],
    notUnderstood: [{ ...entry(40, 'set loose'), scope: 'policy' }],
  };
  const both = entry(12, 'set in-nat');
  const right = {
    rules: [],
    dnat: [dnatRule('odd', '10.1.20.10', { unread: [entry(20, 'set in-dnat'), both] })],
    snat: [snatRule('odd', { kind: 'none' }, { unread: [both, entry(8, 'set in-snat'), entry(12, 'set other')] })],
  };
  const report = compare(left, right);
  assert.deepEqual(report.notUnderstood.map(({ side, line, text }) => `${side} ${line} ${text}`), [
    'left 30 set in-rule', 'left 40 set loose',
    'right 8 set in-snat', 'right 12 set in-nat', 'right 12 set other', 'right 20 set in-dnat',
  ]);
  assert.equal(report.verdict, 'different');
  assert.match(report.headline, /; 6 statements were not understood\.$/);
});

test('a statement with one text and two keys says that something behind it differs', () => {
  const lines = (key) => ({ notUnderstood: [{ line: 4, text: 'set odd thing', key, shared: true, scope: 'policy' }] });
  assert.deepEqual(compare(lines('one'), lines('two')).blockers, ['set odd thing (old line 4, new line 4) is on both sides, but it or something it depends on differs']);
});

test('an assumption across vendors is listed and is not a plain same', () => {
  const rules = [web({ conditions: [[condition('app:ssl', true, true)]] })];
  const report = compare({ rules }, { rules, vendor: 'fortigate' });
  assert.equal(report.verdict, 'cannot-tell');
  assert.equal(report.headline, 'Same, if these assumptions hold.');
  assert.deepEqual(report.assumptions, ['app:ssl means the same on both sides']);
  assert.equal(compare({ rules }, { rules }).verdict, 'same');
});

test('forwarding out of a link without a partner is different from a drop and unsure against a forward', () => {
  const links = [...LINKS(), link('extra', '10.1.40.1/24')];
  const rules = [rule('all')];
  const via = { links, rules, routes: [route('0.0.0.0/0', 'extra', '10.1.40.2')] };
  assert.equal(compare(via, { rules: [] }).verdict, 'different');
  const report = compare(via, { rules });
  assert.ok(report.unsure.some((each) => each.why.includes('which link is the partner of extra is not known')));
  assert.ok(!report.differences.some((each) => each.from.join() === 'lan' && each.to.includes('extra') && each.cause === 'route'));
});

test('a rule split in two is the same', () => {
  const half = (name, source) => rule(name, { in: ['lan'], out: ['wan'], match: match({ services: tcp(443), source: addresses(source) }) });
  assert.equal(compare({ rules: [half('all', '10.1.10.0/24')] }, { rules: [half('low', '10.1.10.0/25'), half('high', '10.1.10.128/25')] }).verdict, 'same');
});

test('exact is false when the listed box is larger than the set', () => {
  const pair = (name, source, port) => rule(name, { in: ['lan'], out: ['wan'], match: match({ services: tcp(port), source: addresses(source) }) });
  const report = compare({ rules: [] }, { rules: [web({ source: { ranges: [range('10.1.10.5'), range('10.1.10.9')], conditions: [], negated: false }, services: { terms: [...tcp(22).terms], conditions: [], negated: false } })] });
  assert.equal(ipv4(report)[0].exact, true);
  const corner = rule('corner', { in: ['lan'], out: ['wan'], action: 'drop', match: match({ services: tcp(80), source: addresses('10.1.10.5') }) });
  const open = pair('two', '10.1.10.4/31', 22);
  open.match.services = { ...anyService(), terms: [...tcp(22).terms, ...tcp(80).terms] };
  const boxed = compare({ rules: [] }, { rules: [corner, open] });
  assert.equal(ipv4(boxed)[0].exact, false);
  assert.match(ipv4(boxed)[0].text, /^Some hosts in /);
});

test('a source that the routes put elsewhere is marked unlikely', () => {
  const report = compare({ rules: [] }, { rules: [web({ source: addresses('10.1.20.0/24') })] });
  assert.equal(ipv4(report)[0].unlikelySource, true);
});

test('more than 2,000 conditions is refused, not judged', () => {
  const rules = [web({ conditions: [Array.from({ length: 2001 }, (_, i) => condition(`user:${i}`))] })];
  assert.throws(() => compare({ rules }, { rules }), /^Error: This comparison is too large/);
});

test('too many nodes is refused, not judged', () => {
  assert.throws(() => compare({}, {}, { maxNodes: 200 }), /^Error: This comparison is too large/);
});

test('onProgress gets plain sentences', () => {
  const seen = [];
  compare({}, {}, { onProgress: (text) => seen.push(text) });
  assert.deepEqual(seen, ['Comparing IPv4', 'Checking the answer', 'Comparing IPv6', 'Checking the answer']);
});

test('traffic back out of its own link is not compared against a drop, and is against a forward', () => {
  const rules = [rule('all')];
  const hairpin = { rules, routes: [route('0.0.0.0/0', 'wan', '203.0.113.1'), route('198.51.100.0/24', 'lan', '10.1.10.9')] };
  const dropping = { rules, routes: [route('0.0.0.0/0', 'wan', '203.0.113.1'), route('198.51.100.0/24', 'drop')] };
  const fromLan = [rule('lan', { in: ['lan'] })];
  const report = compare({ ...hairpin, rules: fromLan }, { ...dropping, rules: fromLan });
  assert.ok(!report.differences.some((each) => each.from.join() === 'lan'));
  assert.deepEqual([report.verdict, report.blockers], ['same', []]);
  assert.ok(report.notCompared.some((each) => each.what === 'traffic that enters and leaves by the same link'));
  assert.equal(compare(hairpin, { rules }).verdict, 'different');
  assert.ok(!compare(hairpin, hairpin).notCompared.some((each) => /same link/.test(each.what)));
});

// ---- Random pairs ----

function generator(seed) {
  let state = seed;
  const next = (count) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * count);
  };
  const chance = (percent) => next(100) < percent;
  const choose = (list) => list[next(list.length)];
  const some = (list) => (chance(50) ? 'any' : [...new Set([choose(list), choose(list)])]);
  const NAMES = ['wan', 'lan', 'dmz'];
  const PREFIXES = ['10.1.10.0/24', '10.1.10.0/28', '10.1.10.5', '10.1.20.0/24', '10.1.20.10', '198.51.100.0/24', '203.0.113.3', '0.0.0.0/0'];
  const conditions = () => ({ ...condition(choose(['app:a', 'app:b']), chance(85)), real: chance(75) });
  const list = () => ({
    ranges: chance(40) ? [range('0.0.0.0/0')] : [range(choose(PREFIXES))],
    conditions: chance(8) ? [conditions()] : [],
    negated: chance(8),
  });
  const service = () => {
    if (chance(35)) return anyService();
    const icmp = chance(10);
    const from = choose([22, 80, 443]);
    return {
      terms: [{ protocol: icmp ? 1 : choose([6, 17]), sourcePorts: null, destinationPorts: icmp ? null : [from, from + choose([0, 0, 400])], icmp: icmp ? { type: 8, code: null } : null }],
      conditions: chance(5) ? [conditions()] : [],
      negated: chance(8),
    };
  };
  const unread = () => (chance(8) ? [unreadLine(chance(70))] : []);
  const matching = (view, dnatNames) => ({
    ...anyMatch(), source: list(), destination: list(), services: service(), destinationView: view,
    dnat: dnatNames.length && chance(10) ? choose(['none', [choose(dnatNames)]]) : 'either',
    conditions: chance(8) ? [[conditions()]] : [],
  });
  const pool = () => choose([
    { kind: 'none', ranges: [], map: [] },
    { kind: 'egress-address', ranges: [], map: [] },
    { kind: 'pool', ranges: [range(choose(['203.0.113.4', '192.0.2.8/30']))], map: [] },
    { kind: 'mapped', ranges: [], map: [{ low: ip('10.1.10.3'), high: ip('10.1.10.9'), toLow: ip(choose(['203.0.113.4', '10.1.10.3', '192.0.2.1'])) }] },
  ]);
  const makeRule = (name, dnatNames) => rule(name, {
    in: some(NAMES), out: some(NAMES), match: matching(chance(70) ? 'translated' : 'original', dnatNames),
    action: chance(70) ? 'permit' : 'drop', snat: chance(10) ? pool() : null, unread: unread(),
  });
  const makeFirewall = () => {
    const dnat = Array.from({ length: next(3) }, (_, i) => dnatRule(`d${i}`, '10.1.20.10', {
      in: some(NAMES), originalOut: chance(25) ? [choose(NAMES)] : 'any',
      match: { ...matching('original', []), source: chance(70) ? addresses('0.0.0.0/0') : list(), destination: addresses(choose(['203.0.113.3', '198.51.100.0/24', '10.1.20.0/24'])) },
      map: chance(10) ? [] : [choose([piece('203.0.113.3', '10.1.20.10'), piece('203.0.113.3', '10.1.10.5'), { low: ip('198.51.100.3'), high: ip('198.51.100.12'), toLow: ip('10.1.20.8') }])],
      ports: chance(25) ? [{ low: 440n, high: 445n, toLow: BigInt(choose([22, 81])) }] : [],
      forcesOut: chance(10) ? choose(NAMES) : null, unread: unread(),
    }));
    const dnatNames = dnat.map((each) => each.name);
    const links = [link('wan', '203.0.113.2/29'), link('lan', '10.1.10.1/24', chance(12) ? { carries: { 4: choose([false, null]) } } : {}), link('dmz', chance(5) ? '10.1.21.1/24' : '10.1.20.1/24', { enabled: !chance(5) })];
    const routes = [route('0.0.0.0/0', choose(['wan', 'wan', 'wan', 'drop']), choose(['203.0.113.1', '203.0.113.4']))];
    if (chance(20)) routes.push(route(choose(['198.51.100.0/24', '0.0.0.0/0', '10.9.0.0/16']), choose(['dmz', 'wan', 'drop']), '10.1.20.254'));
    const stages = [{ rules: Array.from({ length: 1 + next(8) }, (_, i) => makeRule(`r${i}`, dnatNames)), otherwise: [{ in: 'any', out: 'any', action: chance(15) ? 'permit' : 'drop' }] }];
    if (chance(10)) stages.push({ rules: [makeRule('out', dnatNames)], otherwise: [{ in: 'any', out: 'any', action: 'permit' }] });
    return checkModel({
      ...newFirewall('srx'), links, routes, stages, dnat,
      snat: Array.from({ length: next(3) }, (_, i) => snatRule(`s${i}`, pool(), { in: some(NAMES), out: some(NAMES), outView: chance(20) ? 'original' : 'final', match: matching('translated', dnatNames), unread: unread() })),
      learnsRoutes: { yes: chance(12), why: 'bgp' },
      steersTraffic: chance(8) ? { yes: true, why: 'pbr', key: choose(['a', 'a', 'b']), lines: [1] } : { yes: false, why: '', key: '', lines: [] },
    });
  };
  // The new side is the old one, often with one part taken from another firewall, so that "same" also happens.
  const pair = () => {
    const left = makeFirewall();
    if (chance(20)) return [left, makeFirewall()];
    const other = makeFirewall();
    const right = structuredClone(left);
    const part = choose(['nothing', 'nothing', 'routes', 'stages', 'dnat', 'snat', 'links', 'learnsRoutes', 'steersTraffic', 'rule']);
    if (part === 'rule') right.stages[0].rules[next(right.stages[0].rules.length)] = { ...makeRule('new', right.dnat.map((each) => each.name)) };
    else if (part === 'dnat' || part === 'stages') {
      right.dnat = other.dnat;
      right.stages = other.stages;
    } else if (part !== 'nothing') right[part] = other[part];
    // NAT rules taken from one firewall can name a dnat rule that only the other had.
    const known = new Set(right.dnat.map((each) => each.name));
    const rules = [...right.stages.flatMap((stage) => stage.rules), ...right.snat];
    for (const each of rules) if (Array.isArray(each.match.dnat) && !each.match.dnat.every((name) => known.has(name))) each.match.dnat = 'none';
    return [left, checkModel(right)];
  };
  const packet = (rows) => {
    const protocol = choose([6, 6, 6, 17, 1, 47]);
    const ported = protocol === 6 || protocol === 17;
    const names = new Map();
    return {
      ingress: next(rows), egress: next(rows), family: 4, protocol,
      source: ip(choose(['10.1.10.5', '10.1.10.3', '10.1.10.200', '10.1.20.10', '198.51.100.9', '203.0.113.4'])),
      sourcePort: ported ? 40000 : 0,
      destination: ip(choose(['203.0.113.3', '198.51.100.7', '10.1.20.10', '10.1.20.1', '10.1.10.5', '203.0.113.2', '10.9.1.1'])),
      destinationPort: ported ? choose([22, 80, 81, 443, 444, 842]) : protocol === 1 ? choose([2048, 0]) : 0,
      // Every condition is decided once per packet, the same for both sides.
      conditions: { get: (name) => { if (!names.has(name)) names.set(name, chance(50)); return names.get(name); } },
    };
  };
  return { pair, packet };
}

/** Compare random pairs; compareFirewalls checks its sets against the oracle, and "same" is checked again here. */
function randomPairs(from, count) {
  const verdicts = { same: 0, different: 0, 'cannot-tell': 0 };
  for (let seed = from; seed < from + count; seed++) {
    const { pair, packet } = generator(seed);
    const [left, right] = pair();
    const report = compareFirewalls(left, right);
    verdicts[report.verdict]++;
    const table = pairLinks(left, right, []);
    for (let i = 0; i < 200; i++) {
      const each = packet(table.rows.length);
      const [old, fresh] = [outcomeOf(left, 'left', table.leftId, each), outcomeOf(right, 'right', table.rightId, each)];
      if (report.verdict !== 'same') continue;
      // With an unknown egress on one side only, each side has its own.
      const own = old.egressReason !== fresh.egressReason ? outcomeOf(right, 'right', table.rightId, { ...each, egress: (each.egress + 1) % table.rows.length }) : fresh;
      assert.equal(compared(old.outcome), compared(fresh.outcome), `seed ${seed}`);
      assert.equal(compared(old.outcome), compared(own.outcome), `seed ${seed}`);
    }
  }
  return verdicts;
}

// Found by random pairs: each once left packets out of the listed differences.
for (const seed of [20000, 20401]) {
  test(`random pair ${seed} lists every packet that differs`, () => { randomPairs(seed, 1); });
}

for (let batch = 0; batch < 4; batch++) {
  test(`random pairs agree with the oracle, batch ${batch + 1}`, () => {
    const verdicts = randomPairs(1 + batch * 50, 50);
    assert.ok(verdicts.same > 0 && verdicts.different > 0, JSON.stringify(verdicts));
  });
}

test('routes learned on both sides are one assumption unless the keys are equal, for one vendor too', () => {
  const learns = (key, lines = [3, 4]) => ({ learnsRoutes: { yes: true, why: 'bgp', key, lines } });
  assert.equal(compare(learns('srx:a'), learns('srx:a')).verdict, 'same');
  const report = compare(learns('srx:a'), learns('srx:b', [9]));
  assert.equal(report.verdict, 'cannot-tell');
  assert.equal(report.headline, 'Same, if these assumptions hold.');
  assert.deepEqual(report.assumptions, ['both firewalls learn the same routes (old lines 3-4; new line 9)']);
  // A reader that gives no key: never equal, not even to itself.
  const none = { learnsRoutes: { yes: true, why: 'bgp' } };
  assert.deepEqual(compare(none, none).assumptions, ['both firewalls learn the same routes']);
  assert.ok(!compare(learns('srx:a'), {}).assumptions.length);
});

test('a NAT rule that maps a range one to one says the range it maps to, not one address', () => {
  const rules = [rule('in', { in: ['wan'] })];
  const mapped = (to) => ({ rules, dnat: [dnatRule('pub', to, {
    match: match({ destinationView: 'original', destination: addresses('198.51.100.0/24') }),
    map: [{ low: ip('198.51.100.0'), high: ip('198.51.100.255'), toLow: ip(to) }],
  })] });
  const [line] = ipv4(compare(mapped('10.1.10.0'), mapped('10.1.20.0'))).filter((each) => each.cause === 'destination-nat');
  assert.match(line.left.result, /destination becomes 10\.1\.10\.0\/24, one for one$/);
  assert.match(line.right.result, /destination becomes 10\.1\.20\.0\/24, one for one$/);
  assert.match(line.text, /before, .*10\.1\.10\.0\/24, one for one; now, /);
});

test('an unsure item names each side\'s deciding rules, also those the traffic falls through to', () => {
  const app = web({ destination: { ranges: [], conditions: [condition('app:crm')], negated: false } }, { name: 'app' });
  const report = compare({ rules: [web()] }, { rules: [app, web({}, { name: 'rest', action: 'drop' })] });
  const [line] = report.unsure.filter((each) => each.ipVersion === 4);
  assert.deepEqual(line.right.ruleIndexes, [0, 1]);
  assert.equal(line.right.rule, 'app');
});

test('a cut list says so for the list that was cut, and truncated is only about shortened values', () => {
  const rules = Array.from({ length: 600 }, (_, i) => rule(`c${i}`, {
    in: ['lan'], out: ['wan'], match: match({ services: tcp(1000 + 2 * i), destination: { ranges: [], conditions: [condition(`app:x${i}`)], negated: false } }),
  }));
  const report = compare({ rules: [web(), ...rules] }, { rules: [] });
  assert.equal(report.cut, true);
  assert.ok(report.unsure.length >= 500);
  assert.match(report.headline, /: 1 difference, and at least \d+ things the configs cannot settle\.$/);
  assert.deepEqual(report.unsure.filter((each) => each.truncated), []);
  assert.equal(compare({}, {}).cut, false);
});

// "Different, when": one real shared condition is enough to say "different".
const real = (key, shared = true) => ({ ...condition(key, shared), real: true });
const app = (name, keys, action = 'permit') => web({ conditions: keys.map((each) => [each]) }, { name, action });

test('permit to deny on a rule for one application is "different", with when', () => {
  const report = compare({ rules: [app('a', [real('app:fb')])] }, { rules: [app('a', [real('app:fb')], 'drop')] });
  assert.equal(report.verdict, 'different');
  assert.deepEqual(report.unsure.length, 0);
  const [line] = ipv4(report);
  assert.deepEqual([ipv4(report).length, line.kind, line.when], [1, 'closed', ['app:fb']]);
  assert.match(line.text, /by tcp 443, when app:fb applies\.$/);
});

test('one-sided, unknown or two conditions at once stay "cannot-tell"', () => {
  const flip = (keys, extra = []) => compare({ rules: [...extra, app('a', keys)] }, { rules: [...extra, app('a', keys, 'drop')] });
  assert.equal(flip([real('app:fb', false)]).verdict, 'cannot-tell');
  assert.equal(flip([condition('app:fb')]).verdict, 'cannot-tell');
  assert.equal(flip([real('app:a'), real('app:b')]).verdict, 'cannot-tell');
  // Something this tool does not know could hide it: a policy order, or a rule it did not understand.
  assert.equal(flip([real('app:fb'), condition('policy order')]).verdict, 'cannot-tell');
  assert.equal(flip([real('app:fb')], [app('odd', [], 'drop')].map((each) => ({ ...each, unread: [unreadLine(true)] }))).verdict, 'cannot-tell');
});

test('opposite effects under two different conditions are two items', () => {
  const rules = (first, second) => [app('a', [real('app:a')], first), app('b', [real('app:b')], second)];
  const report = compare({ rules: rules('drop', 'permit') }, { rules: rules('permit', 'drop') });
  assert.deepEqual(ipv4(report).map((each) => [each.kind, each.when]).sort(), [['closed', ['app:b', 'app:a does not apply']], ['opened', ['app:a']]]);
});

test('alternatives in one rule make one item; what happens without a condition says so', () => {
  const either = (action) => web({ conditions: [[real('app:a'), real('app:b')]] }, { action });
  const both = compare({ rules: [either('permit')] }, { rules: [either('drop')] });
  assert.deepEqual(ipv4(both).map((each) => each.when), [['app:a or app:b']]);
  assert.match(both.differences[0].text, /when app:a or app:b applies\.$/);

  const blocked = app('a', [real('app:a')], 'drop');
  const without = compare({ rules: [blocked, web()] }, { rules: [blocked, web({}, { action: 'drop' })] });
  assert.equal(without.verdict, 'different');
  assert.deepEqual(ipv4(without).map((each) => each.when), [['app:a does not apply']]);
  assert.match(without.differences[0].text, /when app:a does not apply\.$/);
});

test('a change that no condition touches carries an empty when', () => {
  assert.deepEqual(ipv4(compare({}, { rules: [] }))[0].when, []);
});

/** Whether a destination as the report writes it ("a", "a/n" or "a-b") holds an address. */
const holds = (text, address) => {
  if (text === 'any') return true;
  const [first, last] = text.split('-');
  const { low, high } = last ? { low: ip(first), high: ip(last) } : range(first);
  return low <= ip(address) && ip(address) <= high;
};

test('traffic to an own address does not depend on what the link carries', () => {
  const report = compare(ports(undefined), ports({ 6: null }));
  assert.equal(report.verdict, 'cannot-tell');
  const items = report.unsure.filter((each) => each.ipVersion === 6);
  assert.ok(items.length > 0);
  // The links own 2001:db8:0::1, 2001:db8:1::1 and 2001:db8:2::1.
  for (const each of items) {
    for (const own of ['2001:db8::1', '2001:db8:1::1', '2001:db8:2::1']) {
      assert.ok(!each.destinations.some((text) => holds(text, own)), `${own} in ${each.destinations}`);
    }
  }
  assert.equal(compare(ports({ 6: false }), ports({ 6: null })).verdict, 'cannot-tell');
});

// ---- Every rule on the path, and rules that take no part ----

const asa = (outRules, inRules = ['access-list IN extended permit ip any any']) => readConfig([
  'ASA Version 9.16(1)', 'hostname x',
  'interface GigabitEthernet0/0', ' nameif outside', ' security-level 0', ' ip address 203.0.113.2 255.255.255.0',
  'interface GigabitEthernet0/1', ' nameif inside', ' security-level 100', ' ip address 10.0.0.1 255.255.255.0',
  ...inRules, ...outRules, 'access-group IN in interface inside', ...(outRules.length ? ['access-group OUT out interface outside'] : []), ': end',
].join('\n'));
const web80 = 'access-list OUT extended permit tcp any any eq 80';
const web443 = 'access-list OUT extended permit tcp any any eq 443';

test('a removed line of an outbound list is named, not the inbound rule in front of it', () => {
  const [line] = compareFirewalls(asa([web80, web443]), asa([web80])).differences;
  assert.deepEqual([line.kind, line.left.rule, line.left.result, line.left.ruleIndexes], ['closed', 'OUT line 2', 'allowed by OUT line 2', [0, 2]]);
  assert.deepEqual([line.right.rule, line.right.result, line.right.ruleIndexes], [null, 'dropped, no rule matches in the list with OUT line 1', [0]]);
});

test('one list against two names every rule of the two', () => {
  const inbound = ['access-list IN extended deny tcp any any eq 443', 'access-list IN extended permit ip any any'];
  const [line] = compareFirewalls(asa([web443]), asa([], inbound)).differences.filter((each) => each.services.join() === 'tcp 443');
  assert.deepEqual([line.left.result, line.left.ruleIndexes], ['allowed by IN line 1 and OUT line 1', [0, 1]]);
  assert.equal(line.right.result, 'dropped by IN line 1');
});

test('rules of another routing table are marked as not compared', () => {
  const set = [];
  for (const [n, instance, zone] of [[0, 'A', 'a-in'], [1, 'A', 'a-out'], [2, 'B', 'b-in'], [3, 'B', 'b-out']]) {
    set.push(`set interfaces ge-0/0/${n} unit 0 family inet address 10.0.${n}.1/24`, `set routing-instances ${instance} instance-type virtual-router`,
      `set routing-instances ${instance} interface ge-0/0/${n}.0`, `set security zones security-zone ${zone} interfaces ge-0/0/${n}.0`);
  }
  for (const each of ['a', 'b']) {
    set.push(`set security policies from-zone ${each}-in to-zone ${each}-out policy p-${each} match source-address any destination-address any application any`,
      `set security policies from-zone ${each}-in to-zone ${each}-out policy p-${each} then permit`);
  }
  const read = () => readConfig(set.join('\n'), { context: 'A' });
  const report = compareFirewalls(read(), read());
  assert.deepEqual(report.left.rules.map((each) => each.compared), [true, false]);
  assert.match(toText(report), /srx, 1 rule, 1 more not compared\)/);
});

// ---- A sentence marked exact is true for every packet and every value of the conditions it does not name ----

/** Each entry of `when` must hold: "X does not apply" (X false) or "X or Y" (one of them true). */
function allowedBy(when, values) {
  return when.every((entry) => {
    const not = /^(.*) does not apply$/.exec(entry);
    if (not) return !values.get(not[1]);
    return entry.replace(/ applies$/, '').split(' or ').some((label) => values.get(label));
  });
}

/** Every exact difference of a pair, checked against the oracle at the ends of its ranges, for every value. */
function checkExact(left, right, keys) {
  const [old, fresh] = [firewall(left), firewall(right)];
  const report = compareFirewalls(old, fresh);
  const table = pairLinks(old, fresh, []);
  const row = (name) => table.rows.findIndex((each) => (each.left ?? each.right) === name);
  const ends = (text, fallback) => {
    if (text === 'any') return [ip(fallback)];
    const [first, last] = text.split('-');
    const { low, high } = last ? { low: ip(first), high: ip(last) } : range(first);
    return [low, high];
  };
  let checked = 0;
  for (const item of report.differences.filter((each) => each.ipVersion === 4 && each.exact)) {
    for (let bits = 0; bits < 2 ** keys.length; bits++) {
      const values = new Map(keys.map((key, i) => [key, Boolean(bits & (1 << i))]));
      if (!allowedBy(item.when, values)) continue;
      const conditions = new Map(keys.map((key) => [`rule ${key}`, values.get(key)]));
      for (const service of item.services) {
        const port = service === 'any' ? 443 : Number(/\d+$/.exec(service)[0]);
        for (const from of item.from) {
          for (const source of item.sources.flatMap((each) => ends(each, '10.1.10.7'))) {
            for (const destination of item.destinations.flatMap((each) => ends(each, '198.51.100.7'))) {
              const packet = { family: 4, ingress: row(from), egress: 0, protocol: 6, sourcePort: 40000, destinationPort: port, source, destination, conditions };
              // Own addresses are another item, and "any" covers them.
              const [before, after] = [outcomeOf(old, 'left', table.leftId, packet), outcomeOf(fresh, 'right', table.rightId, packet)].map((each) => each.outcome.kind);
              if (before === 'self' || after === 'self') continue;
              if (from !== 'lan') continue;
              const what = `${item.text} with ${[...values].filter(([, on]) => on).map(([key]) => key)} port ${port}: ${before} then ${after}`;
              if (item.kind === 'opened') assert.ok(before === 'drop' && after === 'forward', what);
              else if (item.kind === 'closed') assert.ok(before === 'forward' && after === 'drop', what);
              else assert.ok(compared(outcomeOf(old, 'left', table.leftId, packet).outcome) !== compared(outcomeOf(fresh, 'right', table.rightId, packet).outcome), what);
              checked++;
            }
          }
        }
      }
    }
  }
  return { report, checked };
}

const lanOnly = { in: ['lan'], out: ['wan'] };
const allow = (name, keys, extra = {}) => rule(name, { ...lanOnly, match: match({ services: tcp(443), conditions: keys.map((each) => [each]) }), ...extra });
const deny = (name, keys) => allow(name, keys, { action: 'drop' });
const once = () => condition('once', true);

test('a condition that is not real and decides the direction is named, and the line is not exact', () => {
  // I5: the new rule also waits for a one-time schedule, and leads elsewhere by nothing else.
  const left = { rules: [allow('a', [real('x')])] };
  const right = { rules: [allow('a', [real('x'), once()])], routes: [route('0.0.0.0/0', 'wan', '203.0.113.4')] };
  const { report } = checkExact(left, right, ['x', 'once']);
  const items = report.differences.filter((each) => each.ipVersion === 4);
  assert.ok(items.length > 0);
  for (const each of items) {
    assert.equal(each.exact, false, each.text);
    assert.match(each.text, /once/, each.text);
  }
});

test('a real condition that has to be false is named too', () => {
  const guest = deny('guest', [real('guest')]);
  const { report, checked } = checkExact({ rules: [guest, allow('fb', [real('fb')])] }, { rules: [guest, deny('fb', [real('fb')])] }, ['guest', 'fb']);
  const [item] = ipv4(report);
  assert.deepEqual([item.exact, item.when], [true, ['fb', 'guest does not apply']]);
  assert.match(item.text, /when fb applies and guest does not apply\.$/);
  assert.ok(checked > 0);
});

test('every branch: no line marked exact is false for some value of a condition it does not name', () => {
  const [x, y, z] = [real('x'), real('y'), real('z')];
  const cases = [
    // whatever the conditions; only the effect depends on one
    [[allow('a', [x])], [deny('a', [x]), allow('rest', [])], ['x']],
    [[allow('all', [])], [deny('some', [x, y])], ['x', 'y']],
    // one real condition
    [[allow('a', [x])], [deny('a', [x])], ['x']],
    [[deny('g', [y]), allow('a', [x])], [deny('g', [y]), deny('a', [x])], ['x', 'y']],
    [[deny('g', [once()]), allow('a', [x])], [deny('g', [once()]), deny('a', [x])], ['x', 'once']],
    // alternatives, with and without something that must be false
    [[deny('g', [z]), web({ conditions: [[x, y]] }, lanOnly)], [deny('g', [z]), web({ conditions: [[x, y]] }, { ...lanOnly, action: 'drop' })], ['x', 'y', 'z']],
    // without any condition
    [[deny('a', [x]), allow('rest', [])], [deny('a', [x]), deny('rest', [])], ['x']],
    [[deny('a', [x]), deny('b', [once()]), allow('rest', [])], [deny('a', [x]), deny('b', [once()])], ['x', 'once']],
  ];
  let checked = 0;
  for (const [left, right, keys] of cases) checked += checkExact({ rules: left }, { rules: right }, keys).checked;
  assert.ok(checked > 20);
});

test('a when phrase says whether a name was matched as the destination', () => {
  const name = { ...real('updates.example.com'), label: 'FQDN updates.example.com' };
  const to = (action) => rule('u', { ...lanOnly, action, match: match({ services: tcp(443), destination: { ranges: [], conditions: [name], negated: false } }) });
  const [item] = ipv4(compare({ rules: [to('permit')] }, { rules: [to('drop')] }));
  assert.match(item.text, /, when the destination matches FQDN updates\.example\.com\.$/);
  assert.deepEqual(item.when, ['the destination matches FQDN updates.example.com']);
});

test('with unrelated egresses, a line that a condition stops names the condition', () => {
  const used = { key: 'application x', label: 'application x', shared: true, real: true, assumption: false, lines: [1] };
  const rules = [rule('all', { in: ['wan'] })];
  const asking = [rule('all', { in: ['wan'], match: match({ conditions: [[used]] }) })];
  const closed = ipv4(compare({ rules }, { rules: asking, ...steers('a') })).filter((each) => each.kind === 'closed');
  assert.ok(closed.length > 0);
  for (const each of closed) assert.deepEqual([each.exact, each.when], [true, ['application x (new config only) does not apply']]);
});

test('a statement that is new on one side blocks, although the other side has its text elsewhere', () => {
  const entry = (line, place) => ({ line, text: 'interface: set security-mode …', key: `${place} captive-portal`, shared: true, scope: 'links' });
  const guest = { notUnderstood: [entry(3, 'guest')] };
  const both = { notUnderstood: [entry(3, 'guest'), entry(9, 'lan')] };
  for (const [left, right, word] of [[guest, both, 'new'], [both, guest, 'old']]) {
    const report = compare(left, right);
    assert.equal(report.verdict, 'cannot-tell');
    assert.deepEqual(report.blockers, [`line 9 of the ${word} config was not understood: interface: set security-mode …`]);
  }
});

test('no statement without a partner ends without a blocker, on random lists', () => {
  let state = 7;
  const random = (limit) => (state = (state * 48271) % 2147483647) % limit;
  for (let round = 0; round < 150; round++) {
    let line = 0;
    const list = () => Array.from({ length: random(4) }, () => ({ line: ++line, text: `set ${'ab'[random(2)]} …`, key: `k${random(3)}`, shared: random(5) > 0, scope: 'policy' }));
    const sides = [list(), list()];
    const report = compare({ notUnderstood: sides[0] }, { notUnderstood: sides[1] });
    const named = report.blockers.join('\n');
    let lonely = 0;
    sides.forEach((mine, index) => {
      const spare = sides[1 - index].filter((each) => each.shared).map((each) => each.key);
      const open = {};
      for (const entry of mine) {
        const at = entry.shared ? spare.indexOf(entry.key) : -1;
        if (at === -1) (open[entry.key] ??= []).push(entry);
        else spare.splice(at, 1);
      }
      for (const entries of Object.values(open)) {
        // Of entries with one key, which of them is left over is free.
        const alike = mine.filter((each) => each.key === entries[0].key);
        const hit = alike.filter((each) => new RegExp(`(^|\\n)line ${each.line} of the|line ${each.line}[,)]`).test(named));
        assert.ok(hit.length >= entries.length, `round ${round}: ${JSON.stringify(sides)} ${named}`);
        lonely += entries.length;
      }
    });
    assert.equal(report.verdict === 'same', lonely === 0, `round ${round}`);
  }
});

test('many repeated lines are counted in good time', () => {
  const text = 'next\n'.repeat(200_000);
  const started = performance.now();
  const report = compare({}, {}, { texts: { left: text, right: `${text}next\n` } });
  assert.deepEqual(report.changedLines, { left: [], right: [200_001] });
  assert.ok(performance.now() - started < 20_000);
});

test('a rule with a note of its own is still compared: only its links decide', () => {
  const report = compare({ notCompared: [{ what: 'the antivirus profile of rule web', lines: [5] }] }, {});
  assert.deepEqual(report.left.rules.map((each) => each.compared), [true]);
});

const hung = (key, vlan, line) => ({ links: [LINKS()[0], link('lan', '10.1.10.1/24', { attachment: { key, vlan, lines: [line] } }), LINKS()[2]] });
const moved = 'lan and lan are the same network, although the port or VLAN is not the same (old line 3; new line 4)';

test('false same: a link that hangs on another port or VLAN is an assumption', () => {
  assert.equal(compare(hung('ge-0/0/1 vlan-id 10', 10, 3), hung('ge-0/0/1 vlan-id 10', 10, 4)).verdict, 'same');
  const report = compare(hung('ge-0/0/1 vlan-id 10', 10, 3), hung('ge-0/0/1 vlan-id 20', 20, 4));
  assert.deepEqual([report.verdict, report.headline, report.assumptions], ['cannot-tell', 'Same, if these assumptions hold.', [moved]]);
  assert.doesNotMatch(JSON.stringify(report), /vlan-id/);
});

test('across vendors only the VLAN numbers can be held against each other', () => {
  const port = [{ what: 'which port and VLAN each link uses', side: 'left', lines: [3] }, { what: 'which port and VLAN each link uses', side: 'right', lines: [4] }];
  const asa = (vlan) => ({ ...hung('Ethernet0/1 secret-key', vlan, 4), vendor: 'asa' });
  const other = compare(hung('ge-0/0/1', 10, 3), asa(20));
  assert.deepEqual([other.verdict, other.assumptions.includes(moved)], ['cannot-tell', true]);
  for (const vlan of [10, null]) {
    const report = compare(hung('ge-0/0/1', 10, 3), asa(vlan));
    assert.deepEqual([report.assumptions.includes(moved), report.notCompared.filter((each) => each.what === port[0].what)], [false, port]);
    assert.doesNotMatch(JSON.stringify(report), /secret-key/);
  }
});

const shared = (tieKey, outs = [['wan', '203.0.113.1'], ['dmz', '10.1.20.2']]) => ({
  tieKey, routes: outs.map(([out, hop]) => route('0.0.0.0/0', out, hop)),
});

test('false same: equal routes over two links that share traffic differently', () => {
  assert.equal(compare(shared('srx weights 1 1'), shared('srx weights 1 1')).verdict, 'same');
  const report = compare(shared('srx weights 1 1'), shared('srx weights 1 9'));
  assert.equal(report.verdict, 'cannot-tell');
  assert.ok(report.unsure.some((each) => each.why.includes('the two sides share traffic over equal routes differently')));
  assert.doesNotMatch(JSON.stringify(report), /weights/);
});

test('false same: equal routes over two next hops of one link that share traffic differently', () => {
  const hops = [['wan', '203.0.113.1'], ['wan', '203.0.113.4']];
  assert.equal(compare(shared('srx weights 1 1', hops), shared('srx weights 1 1', hops)).verdict, 'same');
  const report = compare(shared('srx weights 1 1', hops), shared('srx weights 1 9', hops));
  assert.deepEqual([report.verdict, report.blockers], ['cannot-tell', ['the two sides share traffic over equal routes to one link differently']]);
  assert.doesNotMatch(JSON.stringify(report), /weights/);
});

test('across vendors the report always says that ports and VLANs were not compared', () => {
  const what = 'which port and VLAN each link uses';
  const entries = (left, right) => compare(left, right).notCompared.filter((each) => each.what === what).map(({ side, lines }) => [side, lines]);
  assert.deepEqual(entries({}, { vendor: 'asa' }), [['left', []]]);
  assert.deepEqual(entries({}, { ...hung('vlan 20', 20, 4), vendor: 'asa' }), [['right', [4]]]);
  assert.deepEqual(entries({}, {}), []);
});

const tiedOnOneLink = 'the two sides share traffic over equal routes to one link differently';
const retied = (routes, extra = {}) => compare({ routes, tieKey: 'srx weights 1 1', ...extra }, { routes, tieKey: 'srx weights 1 9', ...extra });

test('false same: two spellings of one prefix share traffic', () => {
  const report = retied([route('0.0.0.0/0', 'wan', '203.0.113.1'), route('0.0.0.1/0', 'wan', '203.0.113.4')]);
  assert.deepEqual([report.verdict, report.blockers], ['cannot-tell', [tiedOnOneLink]]);
});

test('false same: a static route that ties with a connected one shares traffic', () => {
  const report = retied([route('0.0.0.0/0', 'wan', '203.0.113.1'), route('203.0.113.0/29', 'wan', '203.0.113.4', 0)]);
  assert.deepEqual([report.verdict, report.blockers], ['cannot-tell', [tiedOnOneLink]]);
});

test('equal routes that carry nothing do not count, however they share', () => {
  const first = route('0.0.0.0/0', 'wan', '203.0.113.1');
  assert.equal(retied([first, route('0.0.0.0/0', 'wan', '203.0.113.3', 5), route('0.0.0.0/0', 'wan', '203.0.113.4', 5)]).verdict, 'same');
  const links = [...LINKS(), link('spare', '10.1.30.1/24', { enabled: false })];
  assert.equal(retied([first, route('198.51.100.0/24', 'spare', '10.1.30.2'), route('198.51.100.0/24', 'spare', '10.1.30.3')], { links }).verdict, 'same');
  // Shared, but only towards a prefix that no rule lets anything through to.
  const rules = [web({ destination: addresses('198.51.100.0/24') })];
  assert.equal(retied([first, route('192.0.2.0/24', 'wan', '203.0.113.3'), route('192.0.2.0/24', 'wan', '203.0.113.4')], { rules }).verdict, 'same');
});

test('the link map is never quoted: a config passed as the map shows none of its words', () => {
  const marker = 'S3CRETMARKER';
  const mapText = `vpdn password ${marker}\n${marker} = wan\nwan = ${marker}\nnone = ${marker}\n${marker}x = none`;
  const report = compare({}, {}, { mapText });
  assert.equal(report.verdict, 'cannot-tell');
  assert.ok(!JSON.stringify(report).includes(marker), JSON.stringify(report.blockers));
  assert.ok(report.blockers.includes('line 1 of the link map is not `old = new`'));
});
