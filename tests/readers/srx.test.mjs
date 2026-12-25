import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { readSrx } from '../../src/readers/srx.js';
import { sharedAppName } from '../../src/app-names.js';
import { ANY4, ANY6, ReaderError, checkModel } from '../../src/model.js';
import { formatRange, parseIp } from '../../src/ip.js';
import { outcomeOf } from '../../src/oracle.js';

const sample = (name) => fs.readFileSync(new URL(`../samples/${name}`, import.meta.url), 'utf8');
const read = (text, options) => checkModel(readSrx(text, options));

const BASE = `set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/29
set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces ge-0/0/1.0
set security address-book global address lan 10.0.1.0/24
`;
const policy = (name, extra = '', match = 'source-address lan destination-address any application any', from = 'trust', to = 'untrust') => {
  const head = `set security policies from-zone ${from} to-zone ${to} policy ${name}`;
  return `${head} match ${match}\n${head} then permit\n${extra ? `${head} ${extra}\n` : ''}`;
};
const small = (more) => read(BASE + more);
const rulesOf = (firewall) => firewall.stages[0].rules;
const only = (more) => rulesOf(small(more))[0];

const ranges = (list) => list.ranges.map((each) => (each.low === 0n && each.high === (each.family === 4 ? ANY4 : ANY6).high ? `any${each.family}` : formatRange(each))).join(' ');
const services = ({ terms }) => terms.map((term) => {
  if (term.protocol === 'any') return 'any';
  if (term.icmp) return `${term.protocol}/icmp${term.icmp.type}`;
  return `${term.protocol}${term.destinationPorts ? `/${term.destinationPorts.join('-')}` : ''}`;
}).join(' ');
const linesLess = (value) => JSON.stringify(value, (key, each) => (key === 'lines' ? undefined : typeof each === 'bigint' ? String(each) : each));

const OFFICE = [
  ['trust to untrust/block-kiosk', '10.1.10.200', 'any4', 'any', 'drop'],
  ['trust to untrust/users-web', '10.1.10.0/24', 'any4', '6/80-80 6/443-443 17/443-443', 'permit'],
  ['trust to untrust/users-dns-ntp', '10.1.10.0/24', 'any4', '6/53-53 17/53-53 17/123-123', 'permit'],
  ['trust to untrust/users-ping', '10.1.10.0/24', 'any4', '1/icmp8', 'permit'],
  ['trust to untrust/users-v6-web', '2001:db8:1:10::/64', 'any6', '6/443-443', 'permit'],
  ['trust to dmz/block-kiosk', '10.1.10.200', 'any4', 'any', 'drop'],
  ['trust to dmz/users-app', '10.1.10.0/24', '10.1.20.10', '6/22-22 6/443-443', 'permit'],
  ['trust to dmz/users-files', '10.1.10.0/24', '10.1.20.20', '6/445-445', 'permit'],
  ['trust to guest/block-kiosk', '10.1.10.200', 'any4', 'any', 'drop'],
  ['trust to vpn/block-kiosk', '10.1.10.200', 'any4', 'any', 'drop'],
  ['trust to vpn/users-hq', '10.1.10.0/24', '10.9.0.0/16', 'any', 'permit'],
  ['dmz to untrust/servers-updates', '10.1.20.16/28', '198.51.100.0/24', '6/443-443', 'permit'],
  ['guest to untrust/guest-web', '10.1.30.0/24', 'any4', '6/80-80 6/443-443 6/53-53 17/53-53', 'permit'],
  ['untrust to dmz/web-in', 'any4', '10.1.20.10', '6/443-443', 'permit'],
  ['untrust to dmz/admin-in', '198.51.100.128/26', '10.1.20.10', '6/22-22', 'permit'],
  ['untrust to dmz/partner-ssh', '198.51.100.128/26', '10.1.20.20', '6/22-22', 'permit'],
  ['vpn to dmz/hq-app', '10.9.0.0/16', '10.1.20.10', '6/443-443', 'permit'],
  ['vpn to trust/hq-rdp', '10.9.5.0/24', '10.1.10.50-10.1.10.80', '6/3389-3389', 'permit'],
];

test('the sample office reads in full', () => {
  const firewall = read(sample('office.srx.set'));
  assert.equal(firewall.name, 'office-srx');
  assert.deepEqual(firewall.notUnderstood, []);
  assert.deepEqual(rulesOf(firewall).filter((rule) => rule.unread.length), []);
  assert.deepEqual(firewall.links.map((link) => [link.name, link.zone, link.kind, link.addresses.length]), [
    ['ge-0/0/0.0', 'untrust', 'port', 2], ['ge-0/0/1.0', 'trust', 'port', 2], ['ge-0/0/2.0', 'dmz', 'port', 1], ['ge-0/0/3.0', 'guest', 'port', 1], ['st0.0', 'vpn', 'tunnel', 0]]);
  assert.deepEqual(firewall.routes.map((route) => [formatRange({ family: route.family, low: route.prefix.value, high: route.prefix.value }), route.prefix.length, route.out, route.nextHop]), [
    ['0.0.0.0', 0, 'ge-0/0/0.0', '203.0.113.1'], ['10.9.0.0', 16, 'st0.0', null], ['::', 0, 'ge-0/0/0.0', '2001:db8:ffff::1']]);
  const rules = rulesOf(firewall).filter((rule) => !rule.name.endsWith('destination)'));
  assert.deepEqual(rules.map((rule) => [rule.name, ranges(rule.match.source), ranges(rule.match.destination), services(rule.match.services), rule.action]), OFFICE);
  assert.deepEqual(rulesOf(firewall).filter((rule) => rule.name.endsWith('destination)')).map((rule) => [rule.name, rule.action, rule.match.dnat]), [
    'web-in', 'admin-in', 'partner-ssh'].map((name) => [`untrust to dmz/${name} (untranslated destination)`, 'drop', 'none']));
  assert.deepEqual(rules.at(-1).in, ['st0.0']);
  assert.deepEqual(rules.at(-1).out, ['ge-0/0/1.0']);
  assert.deepEqual(firewall.stages[0].otherwise, [{ in: 'any', out: 'any', action: 'drop' }]);
});

test('the sample office NAT: static first, then destination rules; static reverse before source NAT', () => {
  const firewall = read(sample('office.srx.set'));
  assert.deepEqual(firewall.dnat.map((rule) => [rule.name, rule.in.join(), ranges(rule.match.destination), services(rule.match.services),
    rule.map.map((piece) => formatRange({ family: 4, low: piece.toLow, high: piece.toLow })).join(), rule.ports.map((piece) => `${piece.low}>${piece.toLow}`).join()]), [
    ['one-to-one/files', 'ge-0/0/0.0', '203.0.113.4', 'any', '10.1.20.20', ''],
    ['from-outside/web', 'ge-0/0/0.0', '203.0.113.3', '6/443-443', '10.1.20.10', '443>443'],
    ['from-outside/admin', 'ge-0/0/0.0', '203.0.113.3', '6/8443-8443', '10.1.20.10', '8443>22'],
  ]);
  assert.deepEqual(firewall.snat.map((rule) => [rule.name, rule.in === 'any' ? 'any' : rule.in.join(), rule.out.join(), ranges(rule.match.source), rule.to.kind]), [
    ['one-to-one/files reverse', 'any', 'ge-0/0/0.0', '10.1.20.20', 'mapped'],
    ['to-outside/hide', 'ge-0/0/1.0,ge-0/0/2.0,ge-0/0/3.0', 'ge-0/0/0.0', 'any4', 'egress-address'],
  ]);
  assert.equal(formatRange({ family: 4, low: firewall.snat[0].to.map[0].toLow, high: firewall.snat[0].to.map[0].toLow }), '203.0.113.4');
  assert.deepEqual(firewall.notCompared, []);
});

test('curly, CRLF, a byte order mark and a CLI prompt read the same as clean set text', () => {
  const clean = linesLess(read(sample('office.srx.set')));
  const curly = linesLess(read(sample('office.srx.conf')));
  assert.equal(curly, clean);
  const dirty = `\uFEFFadmin@office-srx> show configuration | display set\r\n${sample('office.srx.set').replace(/\n/g, '\r\n')}\r\n{primary:node0}\r\nadmin@office-srx> `;
  assert.equal(linesLess(read(dirty)), clean);
});

test('the wrong thing pasted is an error, never an empty firewall', () => {
  const curly = sample('office.srx.conf');
  for (const text of ['', 'Dec 24 10:00:01 host sshd[12]: session opened', 'set system host-name a', curly.slice(0, curly.length / 2)]) {
    assert.throws(() => readSrx(text), ReaderError, text.slice(0, 40));
  }
  assert.throws(() => readSrx(curly.slice(0, curly.length / 2)), /cut off/);
});

test('zone pair rules come before global rules, and dynamic applications last in their context', () => {
  const firewall = small(`set security policies global policy everyone match source-address any destination-address any application any
set security policies global policy everyone then deny
${policy('apps', '', 'source-address any destination-address any application any dynamic-application junos:HTTPS')}${policy('web')}set security policies default-policy permit-all
`);
  // The order without a condition comes last; before it, one copy for each other order.
  const settled = rulesOf(firewall).slice(-3);
  assert.deepEqual(settled.map((rule) => rule.name), ['trust to untrust/web', 'trust to untrust/apps', 'global/everyone']);
  assert.equal(rulesOf(firewall).length, 15);
  assert.deepEqual(settled[1].match.conditions, [[{ key: 'app:https', label: 'application https', shared: true, assumption: true, real: true, lines: [8, 9] }]]);
  const zoned = ['ge-0/0/0.0', 'ge-0/0/1.0'];
  assert.deepEqual(settled[2].in.slice().sort(), zoned);
  assert.deepEqual(firewall.stages[0].otherwise.map((each) => [each.in === 'any' ? 'any' : each.in.slice().sort(), each.action]), [[zoned, 'permit'], ['any', 'drop']]);
});

test('a routing-only interface is outside what global rules and a permit-all default cover', () => {
  const firewall = small(`set interfaces ge-0/0/5 unit 0 family inet address 10.0.5.1/24
set security policies global policy all match source-address any destination-address any application any
set security policies global policy all then permit
`);
  assert.equal(rulesOf(firewall)[0].in.includes('ge-0/0/5.0'), false);
});

test('conditions: FQDN, unknown application name, custom dynamic application, user, URL category, schedule', () => {
  const rule = only(`set security address-book global address site dns-name Updates.Example.com
set schedulers scheduler night daily start-time 22:00 stop-time 23:00
set system time-zone Europe/Oslo
${policy('p', 'scheduler-name night', 'source-address lan destination-address site application junos-https dynamic-application my-app source-identity corp\\\\staff url-category Enhanced_Games')}`);
  assert.deepEqual(rule.match.destination.conditions.map(({ key, shared, assumption }) => [key, shared, assumption]), [['fqdn:updates.example.com', true, true]]);
  const [[app], [category], [user], [schedule]] = rule.match.conditions;
  assert.match(app.key, /^srx:app:my-app:/);
  assert.equal(app.shared, true);
  assert.match(category.key, /^srx:url-category:Enhanced_Games:/);
  assert.equal(user.key, 'srx:user:corp\\\\staff');
  assert.deepEqual([schedule.key, schedule.shared, schedule.assumption], ['schedule:daily=22:00-23:00', true, true]);
  assert.deepEqual(rule.unread, []);
});

test('schedules are written the way every reader writes them', () => {
  const keys = (body) => {
    const rule = only(`${body.map((each) => `set schedulers scheduler s ${each}\n`).join('')}${policy('p', 'scheduler-name s')}`);
    assert.deepEqual(rule.unread, []);
    return rule.match.conditions.map(([each]) => each.key);
  };
  assert.deepEqual(keys(['monday start-time 9:00 stop-time 17:00', 'friday start-time 13:00:00 stop-time 17:00', 'friday start-time 08:00 stop-time 12:00']),
    ['schedule:weekly friday=08:00-12:00,13:00-17:00;monday=09:00-17:00']);
  assert.deepEqual(keys(['daily start-time 09:00 stop-time 17:00', 'sunday exclude']),
    ['schedule:weekly friday=09:00-17:00;monday=09:00-17:00;saturday=09:00-17:00;thursday=09:00-17:00;tuesday=09:00-17:00;wednesday=09:00-17:00']);
  assert.deepEqual(keys(['start-date 2026-12-24.09:00 stop-date 2026-12-25.09:00']), ['schedule:once=2026/12/24@09:00-2026/12/25@09:00']);
  assert.deepEqual(keys(['daily all-day']), []);
  assert.match(keys(['daily start-time 22:00 stop-time 06:00'])[0], /^srx:schedule:/);
});

test('predefined applications, application sets and custom terms', () => {
  const rule = only(`set applications application two term a protocol udp destination-port 5000-5001
set applications application two term b protocol icmp icmp-type 8
set applications application-set mine application two
set applications application-set mine application junos-smb-session
${policy('p', '', 'source-address lan destination-address any application [ mine junos-cifs junos-ping ]')}`);
  assert.equal(services(rule.match.services), '17/5000-5001 1/icmp8 6/445-445 6/139-139 6/445-445 1');
  assert.deepEqual(rule.unread, []);
});

test('predefined applications are those of Junos 23.4R2', () => {
  const read = (name) => {
    const rule = only(policy('p', '', `source-address lan destination-address any application ${name}`));
    return [rule.unread.length ? 'unread' : services(rule.match.services), ...rule.match.services.conditions.map((each) => each.key)];
  };
  assert.deepEqual(read('junos-smtps'), ['6/587-587 6/465-465']);
  assert.deepEqual(read('junos-ping'), ['1']);
  assert.deepEqual(read('junos-pingv6'), ['58']);
  assert.deepEqual(read('junos-icmp-ping'), ['1/icmp8']);
  assert.deepEqual(read('junos-netbios-session'), ['6/139-139']);
  assert.deepEqual(read('junos-smb-session'), ['6/445-445']);
  assert.deepEqual(read('junos-vnc'), ['6/5800-5800 6/5900-5900']);
  assert.deepEqual(read('junos-ms-rpc-tcp'), ['6/135-135']);
  assert.deepEqual(read('junos-ms-rpc-epm'), ['', 'srx:rpc:6 uuid e1af8308-5d1f-11c9-91a4-08002b14a0fa']);
  assert.deepEqual(read('junos-sun-rpc-nfs'), ['6/111-111 17/111-111', 'srx:rpc:6 program 100000', 'srx:rpc:17 program 100000',
    'srx:rpc:6 program 100003', 'srx:rpc:17 program 100003']);
  assert.deepEqual(read('any'), ['any']);
  assert.deepEqual(read('junos-snmp'), ['unread']);
  assert.deepEqual(read('junos-persistent-nat'), ['unread']);
});

test('app names are shared only where the table is certain', () => {
  assert.equal(sharedAppName('srx', 'junos:HTTPS'), 'https');
  assert.equal(sharedAppName('fortigate', 'HTTPS'), 'https');
  assert.equal(sharedAppName('panos', 'ssl'), 'https');
  assert.equal(sharedAppName('panos', 'web-browsing'), 'http');
  assert.equal(sharedAppName('srx', 'constructor'), null);
  assert.equal(sharedAppName('fortigate', 'Box'), null);
});

test('a name the config does not define, or a statement nobody knows, leaves the rule unread', () => {
  const cases = [
    policy('p', '', 'source-address nowhere destination-address any application any'),
    policy('p', '', 'source-address lan destination-address any application junos-snmp'),
    policy('p', '', 'source-address lan destination-address any application constructor'),
    policy('p', '', 'source-address __proto__ destination-address any application any'),
    policy('p', 'match shiny-new-criterion x'),
    policy('p', 'then permit tunnel ipsec-vpn hq'),
    policy('p', 'then permit application-services uac-policy'),
    policy('p', 'scheduler-name never'),
    `set security address-book global address odd shiny 1\n${policy('p', '', 'source-address odd destination-address any application any')}`,
    `set applications application odd protocol tcp shiny 1\n${policy('p', '', 'source-address lan destination-address any application odd')}`,
    'set security policies from-zone trust to-zone untrust policy p match source-address any\n',
  ];
  for (const text of cases) assert.ok(only(text).unread.length > 0, text);
});

test('names with Markdown or HTML stay text', () => {
  const firewall = small(`set security address-book global address "<b>*x*</b>" 10.0.9.0/24
set security address-book global address __proto__ 10.0.8.0/24
${policy('"<img src=x>|@everyone"', '', 'source-address [ "<b>*x*</b>" __proto__ ] destination-address any application any')}`);
  assert.equal(rulesOf(firewall)[0].name, 'trust to untrust/<img src=x>|@everyone');
  assert.equal(ranges(rulesOf(firewall)[0].match.source), '10.0.9.0/24 10.0.8.0/24');
});

test('unread keys are equal only when the rule and every definition are the same', () => {
  const unread = (more) => only(more).unread[0].key;
  const rule = policy('p', 'match shiny x');
  assert.equal(unread(rule), unread(rule));
  assert.notEqual(unread(rule), unread(policy('p', 'match shiny x', 'source-address any destination-address any application any')));
  assert.notEqual(unread(rule), unread(`set security address-book global address other 10.0.7.0/24\n${rule}`));
  assert.equal(unread(rule), unread(`${rule}${policy('q')}`));
});

test('statements outside rules that are not understood are listed with their scope', () => {
  const scopes = (text) => small(text).notUnderstood.map((each) => each.scope);
  assert.deepEqual(scopes('set interfaces ge-0/0/1 unit 0 family inet shiny'), ['links']);
  assert.deepEqual(scopes('set security zones security-zone trust shiny'), ['links']);
  assert.deepEqual(scopes('set routing-options static route 10.5.0.0/16 next-table other.inet.0'), ['routes', 'routes', 'routes']);
  assert.deepEqual(scopes('set routing-options static route 10.5.0.0/16 next-hop 192.0.2.99'), ['routes']);
  assert.deepEqual(scopes('set security nat shiny'), ['nat']);
  assert.deepEqual(scopes('set security shiny on'), ['policy']);
  assert.deepEqual(scopes('set shiny on'), ['policy']);
  assert.deepEqual(scopes('set security forwarding-options family inet6 mode shiny'), ['policy']);
  assert.deepEqual(scopes('set interfaces ge-0/0/1 unit 0 family shiny'), ['links']);
  assert.deepEqual(scopes('set security nat source rule-set r from zone trust shiny'), ['nat']);
  assert.deepEqual(scopes('set apply-groups extra\nset groups extra security policies default-policy permit-all'), []);
  assert.deepEqual(scopes('set apply-groups extra'), ['policy']);
  assert.deepEqual(scopes('set apply-groups node0\nset groups node0 system host-name a'), []);
  assert.deepEqual(scopes(policy('p', '', undefined, 'trust', 'nowhere')), ['policy']);
});

test('excluded addresses negate the list', () => {
  const rule = only(policy('p', 'match source-address-excluded'));
  assert.equal(rule.match.source.negated, true);
  assert.equal(ranges(rule.match.source), '10.0.1.0/24');
});

test('source NAT: pools, off, and the more specific rule set first', () => {
  const firewall = small(`set security nat source pool out address 203.0.113.4/32 to address 203.0.113.5/32
set security nat source rule-set by-zone from zone trust
set security nat source rule-set by-zone to zone untrust
set security nat source rule-set by-zone rule all match source-address 0.0.0.0/0
set security nat source rule-set by-zone rule all then source-nat pool out
set security nat source rule-set by-port from interface ge-0/0/1.0
set security nat source rule-set by-port to zone untrust
set security nat source rule-set by-port rule skip match destination-address 192.0.2.0/24
set security nat source rule-set by-port rule skip then source-nat off
`);
  assert.deepEqual(firewall.snat.map((rule) => [rule.name, rule.to.kind, rule.to.ranges.map(formatRange).join(), rule.match.destinationView]), [
    ['by-port/skip', 'none', '', 'translated'], ['by-zone/all', 'pool', '203.0.113.4/31', 'translated']]);
  assert.match(firewall.snat[1].match.conditions[0][0].key, /^srx:nat-fallthrough:srx:/);
  assert.deepEqual(firewall.notCompared.map((each) => each.what.slice(0, 31)), ['proxy ARP: NAT uses 203.0.113.4']);
});

test('static NAT maps a whole prefix and its ports both ways', () => {
  const firewall = small(`set security nat static rule-set s from zone untrust
set security nat static rule-set s rule r match destination-address 192.0.2.0/28
set security nat static rule-set s rule r match destination-port 8000 to 8001
set security nat static rule-set s rule r then static-nat prefix 10.0.1.16/28
set security nat static rule-set s rule r then static-nat prefix mapped-port 80 to 81
`);
  const [forward] = firewall.dnat;
  assert.deepEqual(forward.ports, [{ low: 8000n, high: 8001n, toLow: 80n }]);
  assert.equal(forward.map[0].high - forward.map[0].low, 15n);
  assert.deepEqual(firewall.snat[0].match.services.terms.map((term) => [term.protocol, term.sourcePorts]), [[6, [80, 81]], [17, [80, 81]], [132, [80, 81]]]);
  assert.deepEqual(forward.unread, []);
});

test('NAT the reader cannot express is unread', () => {
  const firewall = small(`set security nat destination pool many address 10.0.1.10/32 to address 10.0.1.12/32
set security nat destination rule-set d from zone untrust
set security nat destination rule-set d rule balance match destination-address 192.0.2.1/32
set security nat destination rule-set d rule balance then destination-nat pool many
set security nat destination rule-set d rule missing match destination-address 192.0.2.2/32
set security nat destination rule-set d rule missing then destination-nat pool nothing
set security nat static rule-set s from zone untrust
set security nat static rule-set s rule six match destination-address 192.0.2.3/32
set security nat static rule-set s rule six then static-nat inet
`);
  assert.deepEqual(firewall.dnat.map((rule) => [rule.name, rule.unread.length > 0]), [['s/six', true], ['d/balance', true], ['d/missing', true]]);
  assert.deepEqual(firewall.notUnderstood.map((each) => [each.scope, each.shared, each.key.startsWith('srx:')]), Array(4).fill(['nat', true, true]));
});

test('IPv6 is dropped unless in flow mode; with no statement it depends on the platform', () => {
  const v6 = 'set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::1/64\n';
  const first = (mode) => rulesOf(small(v6 + mode + policy('p')))[0];
  assert.deepEqual([first('set security forwarding-options family inet6 mode drop\n').action, first('set security forwarding-options family inet6 mode drop\n').match.families], ['drop', [6]]);
  assert.deepEqual(first('').match.conditions.map(([each]) => each.key), ['srx:ipv6-mode-default']);
  assert.equal(first('set security forwarding-options family inet6 mode flow-based\n').name, 'trust to untrust/p');
  assert.throws(() => small('set security forwarding-options family inet mode packet-based\n'), /packet mode/);
});

test('routes: discard, tunnel, preference, and what makes a route table uncertain', () => {
  const firewall = small(`set routing-options static route 10.8.0.0/16 discard
set routing-options static route 10.9.0.0/16 qualified-next-hop 203.0.113.1 preference 7
set interfaces ge-0/0/2 unit 0 family inet dhcp
set protocols ospf area 0 interface ge-0/0/1.0
`);
  assert.deepEqual(firewall.routes.map((route) => [route.out, route.nextHop, route.preference]), [['drop', null, 5], ['ge-0/0/0.0', '203.0.113.1', 7]]);
  assert.deepEqual({ yes: firewall.learnsRoutes.yes, why: firewall.learnsRoutes.why }, { yes: true, why: 'DHCP or a negotiated address, OSPF' });
  assert.equal(firewall.links.find((link) => link.name === 'ge-0/0/2.0').dynamicAddress, true);
});

test('an interface filter is a stage of its own, and filter-based forwarding steers traffic', () => {
  const firewall = small(`set interfaces ge-0/0/1 unit 0 family inet filter input pbr
set firewall family inet filter pbr term a then routing-instance other
`);
  assert.equal(firewall.stages.length, 2);
  assert.deepEqual(firewall.stages[1].rules.map((rule) => [rule.name, rule.in, rule.unread.length]), [['filter pbr on ge-0/0/1.0 input', ['ge-0/0/1.0'], 1]]);
  assert.equal(firewall.steersTraffic.yes, true);
});

test('routing instances and logical systems: the user picks one', () => {
  const instances = `${BASE}set routing-instances blue instance-type virtual-router
set routing-instances blue interface ge-0/0/1.0
`;
  assert.throws(() => readSrx(instances), (error) => error instanceof ReaderError && error.contexts.join() === 'default,blue');
  assert.deepEqual(read(instances, { context: 'blue' }).links.map((link) => link.name), ['ge-0/0/1.0']);
  assert.deepEqual(read(instances, { context: 'default' }).links.map((link) => link.name), ['ge-0/0/0.0']);
  assert.throws(() => readSrx(instances, { context: 'red' }), /no context red/);
  const systems = `${BASE}set logical-systems a interfaces ge-0/0/2 unit 1 family inet address 10.0.2.1/24
set logical-systems a security zones security-zone inside interfaces ge-0/0/2.1
`;
  assert.throws(() => readSrx(systems), (error) => error.contexts.join() === 'default,a');
  assert.deepEqual(read(systems, { context: 'a' }).links.map((link) => link.name), ['ge-0/0/2.1']);
});

test('what is not compared is named', () => {
  const firewall = small(`set security zones security-zone trust host-inbound-traffic system-services ssh
${policy('p', 'then permit application-services idp-policy strict')}${policy('q', 'then log session-init')}`);
  assert.deepEqual(firewall.notCompared.map((each) => each.what).sort(), ['inspection profiles on rule trust to untrust/p', 'logging', 'traffic to the firewall itself (host-inbound-traffic)']);
});

// ---------------------------------------------------------------- packets

const office = read(sample('office.srx.set'));
const ids = new Map(office.links.map((link, id) => [link.name, id]));
const PORTS = { outside: 'ge-0/0/0.0', users: 'ge-0/0/1.0', servers: 'ge-0/0/2.0', guest: 'ge-0/0/3.0', vpn: 'st0.0' };
const send = (from, source, destination, protocol, destinationPort) => outcomeOf(office, 'left', ids, {
  ingress: ids.get(PORTS[from]), egress: 0, family: parseIp(source).family, protocol, source: parseIp(source).value, sourcePort: protocol === 1 ? 0 : 40000,
  destination: parseIp(destination).value, destinationPort, conditions: new Map(),
});
const verdict = (...packet) => {
  const { outcome, rule } = send(...packet);
  return [outcome.kind, rule?.split('/')[1] ?? null];
};

// Per rule: a packet it decides, and a near miss that must not be decided the same way.
const PACKETS = [
  ['block-kiosk', ['users', '10.1.10.200', '198.51.100.7', 6, 80], ['drop', 'block-kiosk'], ['users', '10.1.10.201', '198.51.100.7', 6, 80], ['forward', 'users-web']],
  ['users-web', ['users', '10.1.10.5', '192.0.2.9', 17, 443], ['forward', 'users-web'], ['users', '10.1.10.5', '192.0.2.9', 17, 80], ['drop', null]],
  ['users-dns-ntp', ['users', '10.1.10.5', '192.0.2.9', 6, 53], ['forward', 'users-dns-ntp'], ['users', '10.1.10.5', '192.0.2.9', 6, 123], ['drop', null]],
  ['users-ping', ['users', '10.1.10.5', '192.0.2.9', 1, 8 * 256], ['forward', 'users-ping'], ['users', '10.1.10.5', '192.0.2.9', 1, 13 * 256], ['drop', null]],
  ['users-app', ['users', '10.1.10.5', '10.1.20.10', 6, 22], ['forward', 'users-app'], ['users', '10.1.10.5', '10.1.20.11', 6, 22], ['drop', null]],
  ['users-files', ['users', '10.1.10.5', '10.1.20.20', 6, 445], ['forward', 'users-files'], ['users', '10.1.10.5', '10.1.20.20', 6, 139], ['drop', null]],
  ['users-hq', ['users', '10.1.10.5', '10.9.1.1', 17, 9999], ['forward', 'users-hq'], ['users', '10.1.11.5', '10.9.1.1', 17, 9999], ['drop', null]],
  ['users-v6-web', ['users', '2001:db8:1:10::5', '2001:db8:99::1', 6, 443], ['forward', 'users-v6-web'], ['users', '2001:db8:1:10::5', '2001:db8:99::1', 6, 80], ['drop', null]],
  ['servers-updates', ['servers', '10.1.20.20', '198.51.100.7', 6, 443], ['forward', 'servers-updates'], ['servers', '10.1.20.10', '198.51.100.7', 6, 443], ['drop', null]],
  ['guest-web', ['guest', '10.1.30.5', '192.0.2.9', 17, 53], ['forward', 'guest-web'], ['guest', '10.1.30.5', '10.1.10.5', 17, 53], ['drop', null]],
  ['web-in', ['outside', '192.0.2.9', '203.0.113.3', 6, 443], ['forward', 'web-in'], ['outside', '192.0.2.9', '203.0.113.3', 6, 80], ['same-link', null]],
  ['admin-in', ['outside', '198.51.100.130', '203.0.113.3', 6, 8443], ['forward', 'admin-in'], ['outside', '198.51.100.1', '203.0.113.3', 6, 8443], ['drop', null]],
  ['partner-ssh', ['outside', '198.51.100.130', '203.0.113.4', 6, 22], ['forward', 'partner-ssh'], ['outside', '198.51.100.130', '203.0.113.4', 6, 23], ['drop', null]],
  ['hq-app', ['vpn', '10.9.1.1', '10.1.20.10', 6, 443], ['forward', 'hq-app'], ['vpn', '10.9.1.1', '10.1.20.10', 6, 22], ['drop', null]],
  ['hq-rdp', ['vpn', '10.9.5.1', '10.1.10.80', 6, 3389], ['forward', 'hq-rdp'], ['vpn', '10.9.5.1', '10.1.10.81', 6, 3389], ['drop', null]],
];

test('office packets: each rule is hit, and a near miss is not', () => {
  assert.equal(PACKETS.length, 15);
  for (const [name, hit, expected, miss, otherwise] of PACKETS) {
    assert.deepEqual(verdict(...hit), expected, `${name} hit`);
    assert.deepEqual(verdict(...miss), otherwise, `${name} miss`);
  }
});

test('office packets: an outside packet straight to a private server address is dropped', () => {
  assert.deepEqual(verdict('outside', '192.0.2.9', '10.1.20.10', 6, 443), ['drop', 'web-in (untranslated destination)']);
  assert.deepEqual(verdict('outside', '198.51.100.130', '10.1.20.20', 6, 22), ['drop', 'partner-ssh (untranslated destination)']);
});

// ---------------------------------------------------------------- review, fix round 1

test('source NAT rule sets rank by destination context first, then source', () => {
  const contexts = [['interface', 'ge-0/0/1.0', 'ge-0/0/0.0'], ['zone', 'trust', 'untrust'], ['routing-instance', 'default', 'default']];
  const sets = contexts.flatMap(([fromType, from]) => contexts.map(([toType, , to]) => ({ fromType, from, toType, to })));
  const text = [...sets].reverse().map(({ fromType, from, toType, to }) => {
    const set = `set security nat source rule-set ${fromType}.${toType}`;
    return `${set} from ${fromType} ${from}\n${set} to ${toType} ${to}\n${set} rule r match source-address 0.0.0.0/0\n${set} rule r then source-nat off\n`;
  }).join('');
  const order = [...new Set(small(text).snat.map((rule) => rule.name.split('/')[0]))];
  assert.deepEqual(order, [
    'interface.interface', 'zone.interface', 'routing-instance.interface',
    'interface.zone', 'zone.zone', 'routing-instance.zone',
    'interface.routing-instance', 'zone.routing-instance', 'routing-instance.routing-instance']);
});

test('every form of APBR steers traffic, and its key changes with what it refers to', () => {
  const apbr = (target) => `set security advance-policy-based-routing profile p rule r then routing-instance ${target}
set security advance-policy-based-routing from-zone trust policy a match source-address any destination-address any application any
set security advance-policy-based-routing from-zone trust policy a then application-services advance-policy-based-routing-profile p
`;
  assert.equal(small(apbr('isp2')).steersTraffic.yes, true);
  assert.notEqual(small(apbr('isp2')).steersTraffic.key, small(apbr('isp3')).steersTraffic.key);
  assert.equal(small(policy('p', 'then permit application-services advance-policy-based-routing-profile x')).steersTraffic.yes, true);
});

test('a forwarding table filter is not understood and steers traffic', () => {
  for (const head of ['set forwarding-options', 'set routing-instances blue forwarding-options']) {
    const firewall = small(`${head} family inet filter input X\nset firewall family inet filter X term a then discard\n`);
    assert.deepEqual(firewall.notUnderstood.map((each) => each.scope), ['policy'], head);
    assert.equal(firewall.steersTraffic.yes, true, head);
  }
});

test('a traffic selector is a route into its tunnel', () => {
  const vpn = (remote) => `set interfaces st0 unit 0 family inet
set security zones security-zone vpn interfaces st0.0
set security ipsec vpn v bind-interface st0.0
set security ipsec vpn v traffic-selector t local-ip 10.0.1.0/24
set security ipsec vpn v traffic-selector t remote-ip ${remote}
`;
  assert.deepEqual(small(vpn('10.9.0.0/16')).routes.map((route) => [formatRange({ family: 4, low: route.prefix.value, high: route.prefix.value }), route.prefix.length, route.out, route.nextHop, route.preference]),
    [['10.9.0.0', 16, 'st0.0', null, 5]]);
  const everything = small(vpn('0.0.0.0/0'));
  assert.deepEqual([everything.routes, everything.notUnderstood.map((each) => each.scope)], [[], ['routes']]);
});

test('members of an address set are looked up in the set own book', () => {
  const rule = only(`set security address-book global address web 10.9.9.10/32
set security address-book global address-set G address web
set security address-book B address web 10.9.9.20/32
set security address-book B attach zone untrust
${policy('p', '', 'source-address lan destination-address G application any')}`);
  assert.equal(ranges(rule.match.destination), '10.9.9.10');
});

test('the same statement in another place is another question', () => {
  const curly = (first) => {
    const body = (name, grouped) => `policy ${name} { ${grouped ? 'apply-groups G; ' : ''}match { source-address any; destination-address any; application any; } then { permit; } }`;
    return `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } } }
security { zones { security-zone trust { interfaces { ge-0/0/1.0; } } }
 policies { from-zone trust to-zone trust { ${body('a', first === 'a')} ${body('b', first === 'b')} } } }`;
  };
  const key = (text) => read(text).notUnderstood[0].key;
  assert.notEqual(key(curly('a')), key(curly('b')));
});

test('NAT fall-through is a condition only where both rule sets reach, keyed by both', () => {
  const nat = (match) => `set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24
set security zones security-zone trust interfaces ge-0/0/2.0
set security nat source rule-set wide from zone trust
set security nat source rule-set wide to zone untrust
set security nat source rule-set wide rule all match source-address 0.0.0.0/0
set security nat source rule-set wide rule all then source-nat interface
set security nat source rule-set narrow from interface ge-0/0/1.0
set security nat source rule-set narrow to zone untrust
set security nat source rule-set narrow rule skip match destination-address ${match}
set security nat source rule-set narrow rule skip then source-nat off
`;
  const wide = (match) => small(nat(match)).snat.filter((rule) => rule.name.startsWith('wide/'));
  assert.deepEqual(wide('192.0.2.0/24').map((rule) => [rule.in.join(), rule.match.conditions.length]), [['ge-0/0/2.0', 0], ['ge-0/0/1.0', 1]]);
  const key = (match) => wide(match)[1].match.conditions[0][0].key;
  assert.notEqual(key('192.0.2.0/24'), key('198.51.100.0/24'));
});

test('minor review findings', () => {
  // junos-host next to a real zone does not remove the rule.
  assert.deepEqual(rulesOf(small('set security policies global policy g match source-address any destination-address any application any to-zone [ junos-host untrust ]\nset security policies global policy g then deny\n')).map((rule) => rule.name), ['global/g']);
  // Edit commands are not a config.
  assert.throws(() => small('delete security policies\n'), ReaderError);
  // What Junos would not commit still keeps the rule in the key.
  const ghost = (action) => small(`set security policies from-zone ghost to-zone trust policy p match source-address any destination-address any application any\nset security policies from-zone ghost to-zone trust policy p then ${action}\n`).notUnderstood[0].key;
  assert.notEqual(ghost('permit'), ghost('deny'));
  const loop = only(`set security address-book global address-set A address-set B
set security address-book global address-set B address-set A
${policy('p', '', 'source-address A destination-address any application any')}`);
  assert.ok(loop.unread.length > 0);
  // A policy may be called what the drop rule would be called.
  assert.doesNotThrow(() => small(`${policy('p', 'then permit destination-address drop-untranslated')}${policy('"p (untranslated destination)"')}`));
  for (const text of ['set security flow advanced-options drop-matching-link-local-address', 'set security softwires map-e x confidentiality',
    'set services web-proxy secure-proxy p', 'set event-options policy p then change-configuration commands x', 'set interfaces ge-0/0/1 unit 0 family inet targeted-broadcast forward-only']) {
    assert.ok(small(`${text}\n`).notUnderstood.length > 0, text);
  }
  assert.deepEqual(small('set security alg sip disable\n').notCompared.map((each) => each.what), ['ALG settings']);
  const category = (site) => only(`set security content-security custom-objects url-pattern L value ${site}\n${policy('p', 'match url-category C')}`).match.conditions[0][0].key;
  assert.notEqual(category('a.example'), category('b.example'));
});

test('a schedule says that the clock is not compared', () => {
  const firewall = small(`set system time-zone Europe/Oslo\nset schedulers scheduler s daily all-day\n${policy('p', 'scheduler-name s')}`);
  assert.deepEqual(firewall.notCompared, [{ what: 'the clock and time zone, which decide when schedules apply', lines: [6] }]);
});

// ---------------------------------------------------------------- device check, fix round 2

// The LAN is in the main instance, the WAN and a lab network are in routers of their own.
const SPLIT = `set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/29
set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24
set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24
set routing-instances wan instance-type virtual-router
set routing-instances wan interface ge-0/0/0.0
set routing-instances lab instance-type virtual-router
set routing-instances lab interface ge-0/0/2.0
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces ge-0/0/1.0
set security zones security-zone lab interfaces ge-0/0/2.0
set security address-book global address lan 10.0.1.0/24
`;
const split = (more, context = 'default') => read(SPLIT + more, { context });
const keys = (firewall, scope = 'policy') => firewall.notUnderstood.filter((each) => each.scope === scope).map((each) => each.key).sort();
const rulePair = (name, action, from, to, match = 'source-address any destination-address any application any') => {
  const head = `set security policies from-zone ${from} to-zone ${to} policy ${name}`;
  return `${head} match ${match}\n${head} then ${action}\n`;
};

test('a policy to a zone in another routing instance is not lost', () => {
  for (const context of ['default', 'wan']) {
    const permit = split(rulePair('out', 'permit', 'trust', 'untrust'), context);
    const deny = split(rulePair('out', 'deny', 'trust', 'untrust'), context);
    assert.equal(keys(permit).length, 1, context);
    assert.notDeepEqual(keys(permit), keys(deny), context);
    assert.deepEqual(keys(permit), keys(split(rulePair('out', 'permit', 'trust', 'untrust'), context)));
    assert.match(permit.notUnderstood[0].text, /out.*routing instance/);
  }
  // Order among such policies is part of what they mean.
  const two = (first, second) => keys(split(rulePair(first, first === 'a' ? 'permit' : 'deny', 'trust', 'untrust') + rulePair(second, second === 'a' ? 'permit' : 'deny', 'trust', 'untrust')));
  assert.notDeepEqual(two('a', 'b'), two('b', 'a'));
  // What the policy names is in the key.
  const named = rulePair('out', 'permit', 'trust', 'untrust', 'source-address lan destination-address any application any');
  assert.notDeepEqual(keys(split(named)), keys(split(`${named}set security address-book global address lan 10.0.3.0/24\n`)));
  // A global rule for every zone crosses too, and so does a default permit.
  assert.equal(keys(split('set security policies global policy g match source-address any destination-address any application any\nset security policies global policy g then deny\n')).length, 1);
  assert.equal(keys(split('set security policies default-policy permit-all\n')).length, 1);
});

test('a policy wholly in another instance is named as not compared, once for each instance', () => {
  const firewall = split(rulePair('a', 'permit', 'lab', 'lab') + rulePair('b', 'deny', 'lab', 'lab'));
  assert.deepEqual(keys(firewall), []);
  assert.deepEqual(firewall.notCompared, [{ what: 'routing instance lab, compare it on its own', lines: [12, 13, 14, 15] }]);
});

test('NAT rule sets and route leaking between instances are not lost', () => {
  const nat = (action) => `set security nat source rule-set s from zone trust
set security nat source rule-set s to zone untrust
set security nat source rule-set s rule r match source-address 0.0.0.0/0
set security nat source rule-set s rule r then source-nat ${action}
`;
  assert.equal(keys(split(nat('off')), 'nat').length, 1);
  assert.notDeepEqual(keys(split(nat('off')), 'nat'), keys(split(nat('interface')), 'nat'));
  assert.deepEqual(keys(split(nat('off'), 'lab'), 'nat'), []);
  for (const leak of ['set routing-options static route 10.7.0.0/16 next-table wan.inet.0', 'set routing-options rib-groups g import-rib [ inet.0 wan.inet.0 ]',
    'set routing-options instance-import from-wan', 'set routing-instances wan routing-options interface-routes rib-group inet g']) {
    assert.ok(keys(split(`${leak}\n`), 'routes').length > 0, leak);
  }
});

test('metadata streaming on a zone pair is inspection', () => {
  const firewall = small('set security policies from-zone trust to-zone untrust application-services security-metadata-streaming-policy m\n');
  assert.deepEqual(firewall.notUnderstood, []);
  assert.deepEqual(firewall.notCompared.map((each) => each.what), ['inspection: metadata streaming from trust to untrust']);
});

test('source NAT from junos-host is traffic of the firewall itself', () => {
  const firewall = small(`set security nat source rule-set own from zone junos-host
set security nat source rule-set own to zone untrust
set security nat source rule-set own rule r match source-address 0.0.0.0/0
set security nat source rule-set own rule r then source-nat interface
`);
  assert.deepEqual(firewall.snat, []);
  assert.deepEqual(firewall.notCompared, [{ what: 'traffic from the firewall itself (source NAT from junos-host)', lines: [6, 7, 8, 9] }]);
});

const ADVICE = /show configuration \| display inheritance \| no-more/;
const GROUPS = `set groups apps applications application web protocol tcp
set groups apps applications application web destination-port 8080
set groups logs security policies from-zone <*> to-zone <*> policy <*> then log session-close
set apply-groups [ apps logs ]
`;
const WEB = policy('p', '', 'source-address lan destination-address any application web');

test('apply-groups: what a group adds is read, at the line of the group statement', () => {
  const firewall = small(GROUPS + WEB);
  assert.deepEqual(firewall.notUnderstood, []);
  const [rule] = rulesOf(firewall);
  assert.deepEqual([rule.unread, services(rule.match.services), rule.lines.includes(8)], [[], '6/8080-8080', true]);
  assert.deepEqual(firewall.notCompared.map((each) => each.what), ['logging']);
  // A config printed with its inheritance reads the same before and after.
  const printed = `${GROUPS}set applications application web protocol tcp\nset applications application web destination-port 8080\n${WEB}set security policies from-zone trust to-zone untrust policy p then log session-close\n`;
  assert.equal(linesLess(small(printed).stages), linesLess(firewall.stages));
  assert.deepEqual(small(printed).notUnderstood, []);
  const curly = `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } } }
security { zones { security-zone trust { interfaces { ge-0/0/1.0; } } }
## 'web' was inherited from group 'apps'
}`;
  assert.deepEqual(read(curly).notUnderstood, []);
});

test('apply-groups: wildcards, nesting, precedence and except', () => {
  const nested = `set groups outer apply-groups inner
set groups inner applications application web destination-port 8080
set groups outer applications application web protocol tcp
set apply-groups outer
`;
  assert.equal(services(rulesOf(small(nested + WEB))[0].match.services), '6/8080-8080');
  const except = `${GROUPS}set security policies from-zone trust to-zone untrust apply-groups-except logs\n`;
  assert.deepEqual(small(except + WEB).notCompared, []);
  // A group applied where it is named, not above.
  const local = `set groups d security policies from-zone trust to-zone untrust policy p then deny
set security policies from-zone trust to-zone untrust policy p apply-groups d
set security policies from-zone trust to-zone untrust policy p match source-address any destination-address any application any
`;
  assert.deepEqual([only(local).action, only(local).unread], ['drop', []]);
});

test('apply-groups: what is not certain is reported with advice, not guessed', () => {
  const cases = [
    // another value for a leaf that takes one
    `set groups g applications application web destination-port 9090\nset applications application web protocol tcp\nset applications application web destination-port 8080\nset apply-groups g\n`,
    // the other choice
    `set groups g security policies from-zone trust to-zone untrust policy p then deny\nset apply-groups g\n`,
    // a policy the config does not have: where it goes in the order is not known
    `set groups g security policies from-zone trust to-zone untrust policy new then deny\nset apply-groups g\n`,
    `set apply-groups nowhere\n`,
    'set apply-groups "${node}"\n',
    `set groups g applications application "<ap[0-9]>" destination-port 1\nset apply-groups g\n`,
  ];
  for (const text of cases) {
    const found = small(text + WEB).notUnderstood;
    assert.ok(found.length > 0, text);
    assert.match(found[0].text, ADVICE, text);
  }
  const rule = rulesOf(small(`${cases[1]}${WEB}`)).at(-1);
  assert.equal(rule.action, 'permit');
});

test('a simple interface-range is expanded', () => {
  const range = `set interfaces interface-range lan member ge-0/0/5
set interfaces interface-range lan member-range ge-0/0/6 to ge-0/0/7
set interfaces interface-range lan unit 0 family inet filter input f
set security zones security-zone trust interfaces ge-0/0/6.0
`;
  const firewall = small(range);
  assert.deepEqual(firewall.notUnderstood, []);
  assert.deepEqual(firewall.stages[1].rules.map((rule) => rule.in[0]).sort(), ['ge-0/0/5.0', 'ge-0/0/6.0', 'ge-0/0/7.0']);
  const odd = small('set interfaces interface-range lan member "ge-0/0/[1-3]"\nset interfaces interface-range lan unit 0 family inet mtu 1500\n');
  assert.match(odd.notUnderstood[0].text, ADVICE);
});

// ---------------------------------------------------------------- fix round 3

const allKeys = (firewall) => [
  ...firewall.notUnderstood.map((each) => `${each.scope} ${each.key}`),
  ...firewall.stages.flatMap((stage) => stage.rules.flatMap((rule) => rule.unread.map((each) => `${rule.name} ${each.key}`))),
  firewall.steersTraffic.key,
].sort();
const keysOf = (more) => allKeys(small(more));
// A rule nobody can read, so that there is a key to look at.
const ODD = policy('odd', 'match shiny x');

test('a key keeps the order of what has an order', () => {
  const rule = (name, action) => `set groups g security policies from-zone trust to-zone untrust policy ${name} match source-address any destination-address any application any
set groups g security policies from-zone trust to-zone untrust policy ${name} then ${action}
`;
  assert.notDeepEqual(keysOf(`${rule('p1', 'deny')}${rule('p2', 'permit')}set apply-groups g\n`), keysOf(`${rule('p2', 'permit')}${rule('p1', 'deny')}set apply-groups g\n`));
  const lists = (order) => `${rule('p1', 'deny').replace(/groups g/g, 'groups a')}${rule('p2', 'permit').replace(/groups g/g, 'groups b')}set apply-groups [ ${order} ]\n`;
  assert.notDeepEqual(keysOf(lists('a b')), keysOf(lists('b a')));
  const term = (name, then) => `set firewall family inet filter f term ${name} then ${then}\n`;
  const filtered = 'set interfaces ge-0/0/1 unit 0 family inet filter input f\n';
  assert.notDeepEqual(keysOf(filtered + term('a', 'discard') + term('b', 'accept')), keysOf(filtered + term('b', 'accept') + term('a', 'discard')));
  const old = (name, then) => `set firewall filter f term ${name} then ${then}\n`;
  assert.notDeepEqual(keysOf(filtered + old('a', 'discard') + old('b', 'accept')), keysOf(filtered + old('b', 'accept') + old('a', 'discard')));
  const inputs = (list) => `set interfaces ge-0/0/1 unit 0 family inet filter input-list [ ${list} ]\n`;
  assert.notDeepEqual(keysOf(inputs('f g')), keysOf(inputs('g f')));
  // The order of addresses in the book means nothing.
  const two = ['set security address-book global address x 10.0.7.0/24\n', 'set security address-book global address y 10.0.8.0/24\n'];
  assert.deepEqual(keysOf(ODD + two[0] + two[1]), keysOf(ODD + two[1] + two[0]));
});

test('apply-groups-except also stops the groups nested inside the excluded one', () => {
  const nested = `set groups H security policies default-policy permit-all
set groups G security policies apply-groups H
set apply-groups G
`;
  assert.equal(small(nested).stages[0].otherwise.length, 2);
  const excepted = small(`${nested}set security policies apply-groups-except G\n`);
  assert.equal(excepted.stages[0].otherwise.length, 1);
});

test('a wildcard with brackets is one word, quoted or not', () => {
  for (const pattern of ['<ge-[0-9]*>', '"<ge-[0-9]*>"', '<[a-z]*>']) {
    const set = `set groups g interfaces ${pattern} unit 0 family inet filter input f\nset interfaces ge-0/0/1 apply-groups g\n`;
    assert.ok(small(set).notUnderstood.some((each) => ADVICE.test(each.text)), pattern);
    const curly = `groups { g { interfaces { ${pattern} { unit 0 { family inet { filter { input f; } } } } } } }
interfaces { ge-0/0/1 { apply-groups g; unit 0 { family inet { address 10.0.1.1/24; } } } }
security { zones { security-zone trust { interfaces { ge-0/0/1.0; } } } }`;
    assert.ok(read(curly).notUnderstood.some((each) => ADVICE.test(each.text)), pattern);
  }
});

test('a plain export and an inherited export give the same keys where the groups are certain', () => {
  const grouped = `set groups g security address-book global address extra 10.0.7.0/24
set groups g security zones security-zone trust host-inbound-traffic system-services ssh
set groups g routing-options static route 10.5.0.0/16 next-hop 192.0.2.99
set groups node0 system host-name a
set groups node1 system host-name b
set apply-groups "\${node}"
set apply-groups g
`;
  const inherited = `set routing-options static route 10.5.0.0/16 next-hop 192.0.2.99
set security address-book global address extra 10.0.7.0/24
set security zones security-zone trust host-inbound-traffic system-services ssh
`;
  const filtered = `${ODD}set interfaces ge-0/0/1 unit 0 family inet filter input f\nset firewall family inet filter f term t then routing-instance other\n`;
  assert.deepEqual(keysOf(grouped + filtered), keysOf(inherited + filtered));
  assert.equal(keysOf(grouped + filtered).length, 4);
  // With a group that cannot be applied in full, the two stay apart.
  assert.notDeepEqual(keysOf(`set apply-groups nowhere\n${filtered}`), keysOf(filtered));
});

test('named lists take what a group adds beside what is there', () => {
  const firewall = small(`set groups g interfaces ge-0/0/1 unit 0 family inet address 10.0.3.1/24
set groups g interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8::3/64
set groups g interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8::4/64
set groups g security zones security-zone trust interfaces ge-0/0/5.0
set groups g security zones security-zone trust host-inbound-traffic system-services ping
set groups g security nat source pool o address 192.0.2.2/32
set groups g routing-options static route 10.5.0.0/16 qualified-next-hop 203.0.113.3 preference 7
set security zones security-zone trust host-inbound-traffic system-services ssh
set security nat source pool o address 192.0.2.1/32
set routing-options static route 10.5.0.0/16 qualified-next-hop 203.0.113.1 preference 6
set apply-groups g
`);
  assert.deepEqual(firewall.notUnderstood, []);
  const lan = firewall.links.find((link) => link.name === 'ge-0/0/1.0');
  assert.equal(lan.addresses.length, 4);
  assert.equal(firewall.links.find((link) => link.name === 'ge-0/0/5.0').zone, 'trust');
  assert.equal(firewall.routes.length, 2);
});

test('groups: node, undefined, deactivated, apply-path and curly inheritance comments', () => {
  const deny = 'set groups g security policies default-policy permit-all\nset apply-groups g\n';
  const reported = (text) => small(text).notUnderstood.some((each) => ADVICE.test(each.text));
  assert.equal(reported('set groups node0 security policies default-policy permit-all\nset apply-groups "${node}"\n'), true);
  assert.equal(reported('set apply-groups nowhere\n'), true);
  assert.equal(small(deny).stages[0].otherwise.length, 2);
  for (const off of ['deactivate apply-groups g\n', 'deactivate apply-groups\n']) {
    const firewall = small(deny + off);
    assert.deepEqual([firewall.stages[0].otherwise.length, firewall.notUnderstood], [1, []], off);
  }
  const gone = small(`${deny}deactivate groups g\n`);
  assert.equal(gone.stages[0].otherwise.length, 1);
  // What a prefix list takes from elsewhere in the config is in the key with everything else.
  const path = (server) => `set policy-options prefix-list p apply-path "system ntp server <*>"\nset system ntp server ${server}\nset interfaces ge-0/0/1 unit 0 family inet filter input f\nset firewall family inet filter f term t from prefix-list p\n`;
  assert.notDeepEqual(keysOf(path('192.0.2.1')), keysOf(path('192.0.2.2')));
  const curly = `## Last commit: 2026-12-24 by admin
interfaces {
    ##
    ## 'ge-0/0/1' was inherited from group 'g'
    ##
    ge-0/0/1 { unit 0 { family inet { ## '10.0.1.1/24' was inherited from group 'g'
        address 10.0.1.1/24; } } }
}
security { zones { security-zone trust { interfaces { ge-0/0/1.0; } } } }`;
  assert.deepEqual([read(curly).notUnderstood, read(curly).links[0].addresses.length], [[], 1]);
});

// ---------------------------------------------------------------- fix round 4

test('the order of route-sharing policy lists is in the key', () => {
  for (const list of ['routing-options instance-import', 'routing-options instance-export', 'routing-instances v vrf-import', 'routing-instances v vrf-export']) {
    const keys = (order) => keysOf(`${ODD}set ${list} [ ${order} ]\n`);
    assert.notDeepEqual(keys('p1 p2'), keys('p2 p1'), list);
  }
});

test('a group adding to a leaf list is reported however the set line is written', () => {
  const head = 'set security policies from-zone trust to-zone untrust policy m';
  const group = 'set groups g security policies from-zone trust to-zone untrust policy m match application junos-ssh\nset apply-groups g\n';
  const chained = small(`${head} match source-address any destination-address any application junos-http\n${head} then permit\n${group}`);
  assert.ok(chained.notUnderstood.some((each) => ADVICE.test(each.text)));
  assert.deepEqual(services(chained.stages[0].rules[0].match.services), "6/80-80");
  // Written in one line or three, it is the same rule.
  const split = small(`${head} match source-address any\n${head} match destination-address any\n${head} match application junos-http\n${head} then permit\n`);
  const joined = small(`${head} match source-address any destination-address any application junos-http then permit\n`);
  assert.deepEqual(linesLess(joined.stages), linesLess(split.stages));
});

test('inside one term or rule the order of statements does not change a key', () => {
  const filtered = `${ODD}set interfaces ge-0/0/1 unit 0 family inet filter input f\n`;
  const from = 'set firewall family inet filter f term a from protocol tcp\n';
  const then = 'set firewall family inet filter f term a then discard\n';
  const next = 'set firewall family inet filter f term b then accept\n';
  assert.deepEqual(keysOf(filtered + from + then + next), keysOf(filtered + then + from + next));
  // Between the terms it still does.
  assert.notDeepEqual(keysOf(filtered + from + then + next), keysOf(filtered + next + from + then));
  // Community actions are applied in the order written.
  const action = (verb) => `set policy-options policy-statement s term a then community ${verb}\n`;
  assert.notDeepEqual(keysOf(filtered + action('add x') + action('delete y')), keysOf(filtered + action('delete y') + action('add x')));
});

test('many nested groups finish at once, and a group that applies itself ends', () => {
  let chain = 'set apply-groups g0\n';
  for (let i = 0; i < 40; i++) {
    chain += `set groups g${i} security policies apply-groups g${i + 1}\nset groups g${i} security policies apply-groups g${i + 2}\n`;
  }
  chain += 'set groups g40 security policies default-policy permit-all\nset groups g41 security policies default-policy permit-all\n';
  const excepts = Array.from({ length: 40 }, (_, i) => `set security zones apply-groups-except g${i}\n`).join('');
  const inPath = Array.from({ length: 40 }, (_, i) => `set security apply-groups-except x${i}\nset security policies apply-groups-except g${i + 100}\n`).join('');
  const start = Date.now();
  assert.equal(small(chain).stages[0].otherwise.length, 2);
  assert.equal(small(chain + excepts + inPath).stages[0].otherwise.length, 2);
  // Every group on every path is named by an except somewhere else: the work is still bounded.
  assert.ok(small(chain + excepts));
  assert.ok(Date.now() - start < 2000);
  assert.ok(small('set apply-groups g\nset groups g security policies apply-groups g\nset groups g security policies default-policy permit-all\n'));
});

test('junos-host policies say which way, and an explicit primary address stays first', () => {
  const host = (from, to) => `set security policies from-zone ${from} to-zone ${to} policy h match source-address any destination-address any application any
set security policies from-zone ${from} to-zone ${to} policy h then permit
`;
  const what = (firewall) => firewall.notCompared.map((each) => each.what).filter((each) => each.includes('junos-host'));
  assert.deepEqual(what(small(host('junos-host', 'untrust'))), ['traffic from the firewall itself (junos-host policies)']);
  assert.deepEqual(what(small(host('trust', 'junos-host'))), ['traffic to the firewall itself (junos-host policies)']);
  const global = 'set security policies global policy h match source-address any destination-address any application any from-zone junos-host\nset security policies global policy h then permit\n';
  assert.deepEqual(what(small(global)), ['traffic from the firewall itself (junos-host policies)']);
  const primary = small(`set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24 primary
set groups g interfaces ge-0/0/1 unit 0 family inet address 10.0.0.5/24 primary
set apply-groups g
`);
  assert.deepEqual(primary.links.find((link) => link.name === 'ge-0/0/1.0').addresses[0], small('').links.find((link) => link.name === 'ge-0/0/1.0').addresses[0]);
});

test('name resolution is listed as not compared when a DNS name address is used', () => {
  const named = `set security address-book global address web dns-name www.example.com
${policy('n', 'match source-address any destination-address web application any')}`;
  const listed = (more) => small(named + more).notCompared.some((each) => each.what.startsWith('name resolution'));
  assert.equal(listed('set system name-server 192.0.2.53\n'), true);
  assert.equal(listed('set system static-host-mapping www.example.com inet 192.0.2.80\n'), true);
  assert.equal(listed('set groups g system name-server 192.0.2.53\nset apply-groups g\n'), true);
  assert.equal(listed(''), false);
  assert.equal(small('set system name-server 192.0.2.53\n').notCompared.some((each) => each.what.startsWith('name resolution')), false);
});

test('learned routes have a key over everything that decides what is learned', () => {
  const base = `set protocols bgp group g type external
set protocols bgp group g import in
set protocols bgp group g neighbor 203.0.113.1 peer-as 65001
set protocols ospf area 0.0.0.0 interface ge-0/0/1.0
set policy-options policy-statement in term a from prefix-list p
set policy-options policy-statement in term a then accept
set policy-options prefix-list p 10.9.0.0/16
set routing-options autonomous-system 65000
`;
  const key = (text) => small(text).learnsRoutes.key;
  const first = key(base);
  assert.ok(first.startsWith('srx:'));
  // The protocol statements and the DHCP client, by line; BASE is four lines long.
  const at = BASE.split('\n').length;
  assert.deepEqual(small('set protocols ospf area 0.0.0.0 interface ge-0/0/1.0\nset interfaces ge-0/0/2 unit 0 family inet dhcp\n').learnsRoutes.lines, [at, at + 1]);
  for (const [from, to] of [['then accept', 'then reject'], ['10.9.0.0/16', '10.8.0.0/16'], ['neighbor 203.0.113.1', 'neighbor 203.0.113.3'],
    ['area 0.0.0.0', 'area 0.0.0.1'], ['autonomous-system 65000', 'autonomous-system 65009']]) {
    assert.notEqual(key(base.replace(from, to)), first, to);
  }
  const irrelevant = `set protocols bgp group g description upstream
set protocols bgp traceoptions flag all
set security address-book global address other 10.0.7.0/24
set security nat source pool o address 192.0.2.2/32
set applications application x protocol tcp destination-port 7
set system login user someone class super-user
set snmp location here
${policy('unrelated')}`;
  assert.equal(key(base + irrelevant), first);
  const grouped = base.replace('set protocols bgp group g import in\n', 'set groups x protocols bgp group g import in\nset apply-groups x\n');
  assert.equal(key(grouped), first);
  const lan = 'set interfaces ge-0/0/2 unit 0 family inet dhcp';
  assert.notEqual(key(`${lan}\n`), key(`${lan} metric 5\n`));
  assert.deepEqual(small('set routing-options static route 10.5.0.0/16 next-hop 203.0.113.1\n').learnsRoutes, { yes: false, why: '', key: '', lines: [], byLease: false });
});

test('rib-group import policies keep their order; community definitions have none', () => {
  const list = (order) => keysOf(`${ODD}set routing-options rib-groups r import-policy [ ${order} ]\n`);
  assert.notDeepEqual(list('p1 p2'), list('p2 p1'));
  const a = 'set policy-options community a members 65000:1\n';
  const b = 'set policy-options community b members 65000:2\n';
  assert.deepEqual(keysOf(ODD + a + b), keysOf(ODD + b + a));
});

test('the learned-route key holds everything that might change what is learned', () => {
  const base = 'set protocols ospf area 0.0.0.0 interface ge-0/0/1.0\n';
  const key = (more) => small(base + more).learnsRoutes.key;
  const first = key('');
  for (const line of [
    'interfaces ge-0/0/1 unit 0 family iso address 49.0001.0100.0100.0001.00', 'interfaces ge-0/0/1 mtu 9000', 'interfaces ge-0/0/1 unit 0 vlan-id 7',
    'security authentication-key-chains key-chain k key 1 secret x', 'security ike gateway g address 192.0.2.7', 'security ipsec vpn v establish-tunnels immediately',
    'firewall family inet filter protect term t then discard', 'interfaces lo0 unit 0 family inet filter input protect',
    'routing-options static route 10.5.0.0/16 next-hop 203.0.113.1', 'policy-options policy-statement description then reject',
    'system services dhcp-local-server group g interface ge-0/0/1.0', 'chassis aggregated-devices ethernet device-count 2',
    'security policies from-zone junos-host to-zone trust policy h then deny',
    'security policies global policy h match to-zone junos-host',
  ]) assert.notEqual(key(`set ${line}\n`), first, line);
  for (const line of ['interfaces ge-0/0/1 description uplink', 'interfaces ge-0/0/1 unit 0 description uplink', 'routing-options traceoptions flag all',
    'security ike traceoptions flag all']) assert.equal(key(`set ${line}\n`), first, line);
  // A junos-host policy reads the address books.
  const host = 'set security policies from-zone junos-host to-zone trust policy h match source-address a\n';
  assert.notEqual(key(`${host}set security address-book global address a 10.0.7.0/24\n`), key(`${host}set security address-book global address a 10.0.8.0/24\n`));
  // A group that is otherwise harmless still counts for what it says about DHCP.
  const grouped = (value) => `set groups m system services dhcp-local-server group g interface ${value}\nset apply-groups m\n`;
  assert.notEqual(key(grouped('ge-0/0/1.0')), key(grouped('ge-0/0/2.0')));
});

/** Every outcome a packet can have over the order questions, with the given applications detected. */
const orderOutcomes = (text, destinationPort, apps) => {
  const firewall = small(text);
  const linkIds = new Map(firewall.links.map((link, id) => [link.name, id]));
  const kinds = new Set();
  for (let bits = 0; bits < 16; bits++) {
    const conditions = new Map(apps.map((app) => [`rule ${app}`, true]));
    for (let i = 0; i < 4; i++) conditions.set(`rule srx:policy order ${i + 1}`, Boolean(bits & (1 << i)));
    kinds.add(outcomeOf(firewall, 'left', linkIds, {
      ingress: linkIds.get('ge-0/0/1.0'), egress: 0, family: 4, protocol: 6, source: parseIp('10.0.1.5').value, sourcePort: 40000,
      destination: parseIp('198.51.100.7').value, destinationPort, conditions,
    }).outcome.kind);
  }
  return [...kinds].sort().join();
};

test('policy order: what is not settled has both outcomes, and policies of one kind keep their places', () => {
  const rule = (name, action, match, from = 'trust') => {
    const head = from === 'global' ? `set security policies global policy ${name}` : `set security policies from-zone trust to-zone untrust policy ${name}`;
    return `${head} match source-address any destination-address any ${match}\n${head} then ${action}\n`;
  };
  const ssh = 'application any dynamic-application junos:SSH';
  const any = 'application any dynamic-application any';
  const route = 'set routing-options static route 198.51.100.0/24 next-hop 203.0.113.1\n';
  // Traditional before unified, or as written.
  const written = route + rule('block', 'deny', 'application any dynamic-application junos:FACEBOOK') + rule('all', 'permit', 'application any');
  assert.equal(orderOutcomes(written, 443, ['srx:app:junos:FACEBOOK']), 'drop,forward');
  assert.equal(orderOutcomes(written, 443, []), 'forward');
  // "any" as traditional or as unified.
  const wildcard = route + rule('a', 'permit', any) + rule('t', 'deny', 'application any');
  assert.equal(orderOutcomes(wildcard, 80, []), 'drop,forward');
  // Zone pair before or after global: SSH is denied before it is permitted, whatever the order.
  const zones = route + rule('no', 'deny', ssh) + rule('yes', 'permit', ssh) + rule('web', 'permit', 'application junos-https', 'global');
  assert.equal(orderOutcomes(zones, 22, ['app:ssh']), 'drop');
  assert.equal(orderOutcomes(zones, 443, ['app:ssh']), 'drop,forward');
  // Where no order could matter, the rules are written once.
  const settled = small(route + rule('a', 'permit', ssh) + rule('t', 'permit', 'application any'));
  assert.deepEqual(rulesOf(settled).map((each) => each.name), ['trust to untrust/t', 'trust to untrust/a']);
  // "drop-untranslated" is part of the effect.
  const effect = small(route + rule('a', 'permit', any) + rule('t', 'permit destination-address drop-untranslated', 'application any'));
  assert.ok(rulesOf(effect).some((each) => each.match.conditions.flat().some((one) => one.key === 'srx:policy order 1')));
});

test('a link says which IP versions it takes', () => {
  const carries = (more, name = 'ge-0/0/1.0') => small(more).links.find((link) => link.name === name).carries;
  assert.deepEqual(carries(''), { 4: true, 6: false });
  assert.deepEqual(carries('set interfaces ge-0/0/1 unit 0 family inet6\n'), { 4: true, 6: true });
  assert.deepEqual(carries('set interfaces ge-0/0/1 unit 0 family inet6\nset security forwarding-options family inet6 mode drop\n'), { 4: true, 6: false });
  assert.deepEqual(carries('set security zones security-zone trust interfaces st0.0\n', 'st0.0'), { 4: false, 6: false });
  // A group that was not applied could have given the family.
  assert.deepEqual(carries('set apply-groups nowhere\n'), { 4: true, 6: null });
});

test('only conditions that split traffic independently are marked real', () => {
  const text = `set security address-book global address web dns-name www.example.com
set schedulers scheduler work daily start-time 08:00 stop-time 17:00
set schedulers scheduler once start-date 2026-12-31.08:00 stop-date 2026-12-31.17:00
${policy('d', '', 'source-address lan destination-address web application any dynamic-application junos:SSH')}${policy('g', '', 'source-address any destination-address any application any dynamic-application junos:web')}${policy('u', '', 'source-address any destination-address any application any source-identity [ alice authenticated-user ]')}${policy('w', 'scheduler-name work')}${policy('o', 'scheduler-name once')}`;
  const found = new Map();
  for (const rule of rulesOf(small(text))) {
    for (const each of [...rule.match.destination.conditions, ...rule.match.conditions.flat()]) found.set(each.key.replace(/:once=.*/, ':once'), Boolean(each.real));
  }
  const real = [...found].filter(([, is]) => is).map(([key]) => key).sort();
  assert.deepEqual(real, ['app:ssh', 'fqdn:www.example.com', 'schedule:daily=08:00-17:00', 'srx:user:alice']);
  assert.deepEqual([...found].filter(([, is]) => !is).map(([key]) => key.replace(/srx:policy order \d/, 'order')).filter((key) => key !== 'order').sort(),
    ['schedule:once', 'srx:app:junos:web', 'srx:user:authenticated-user']);
});

test('an unknown option on a route or a NAT rule keeps what was read', () => {
  for (const line of ['route 10.5.0.0/16 shiny next-hop 203.0.113.1', 'route 10.5.0.0/16 next-hop 203.0.113.1 shiny',
    'route 10.5.0.0/16 qualified-next-hop 203.0.113.1 shiny 5']) {
    const firewall = small(`set routing-options static ${line}\n`);
    assert.equal(firewall.routes.length, 1, line);
    assert.ok(firewall.notUnderstood.some((each) => each.scope === 'routes'), line);
  }
  const source = (more) => small(`set security nat source pool p address 192.0.2.1/32
set security nat source rule-set r from zone trust
set security nat source rule-set r to zone untrust
set security nat source rule-set r rule a match source-address 10.0.1.0/24
${more}`);
  for (const then of ['pool p shiny', 'interface shiny', 'off shiny']) {
    const [rule] = source(`set security nat source rule-set r rule a then source-nat ${then}\n`).snat;
    assert.deepEqual([rule.to.kind, rule.unread.length > 0], [then.startsWith('pool') ? 'pool' : then.startsWith('interface') ? 'egress-address' : 'none', true], then);
    assert.equal(rule.unread.some((each) => /no action/.test(each.text)), false, then);
  }
  const from = small(`set security nat source rule-set r from zone trust shiny
set security nat source rule-set r to zone untrust shiny
set security nat source rule-set r rule a match source-address 10.0.1.0/24
set security nat source rule-set r rule a then source-nat interface
`);
  assert.equal(from.snat.length, 1);
  assert.ok(from.notUnderstood.some((each) => each.scope === 'nat'));
  const fixed = small(`set security nat static rule-set s from zone untrust
set security nat static rule-set s rule a match destination-address 192.0.2.9/32
set security nat static rule-set s rule a then static-nat prefix shiny 10.0.1.9/32
`);
  assert.equal(fixed.dnat[0].map.length, 1);
  assert.equal(fixed.snat.length, 1);
  assert.ok(fixed.dnat[0].unread.length > 0);
});

test('system settings that might decide whether a peer comes up are in the learned-route key', () => {
  const base = 'set protocols ospf area 0.0.0.0 interface ge-0/0/1.0\n';
  const key = (more) => small(base + more).learnsRoutes.key;
  const first = key('');
  for (const line of ['system default-address-selection', 'system processes routing disable', 'system internet-options no-source-quench']) {
    assert.notEqual(key(`set ${line}\n`), first, line);
  }
  for (const line of ['system host-name x', 'system login user a class super-user', 'system syslog host 192.0.2.4 any any', 'system ntp server 192.0.2.5',
    'system time-zone UTC', 'system services ssh', 'system name-server 192.0.2.53']) assert.equal(key(`set ${line}\n`), first, line);
  // Also where it stands in a group that is otherwise harmless.
  assert.notEqual(key('set groups m system default-address-selection\nset apply-groups m\n'), first);
});

// ---------------------------------------------------------------- switching

const SWITCHED = `set vlans users vlan-id 10
set vlans users l3-interface irb.10
set vlans guest vlan-id 20
set vlans guest l3-interface irb.20
set interfaces irb unit 10 family inet address 10.0.10.1/24
set interfaces irb unit 20 family inet address 10.0.20.1/24
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members users
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members guest
set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/29
set interfaces ge-0/0/3 unit 30 vlan-id 30
set interfaces ge-0/0/3 unit 30 family inet address 10.0.30.1/24
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust interfaces irb.10
set security zones security-zone trust interfaces irb.20
set security zones security-zone trust interfaces ge-0/0/3.30
`;
const linkOf = (text, name) => read(text).links.find((link) => link.name === name);
const changed = (from, to) => {
  const text = SWITCHED.replace(from, to);
  assert.notEqual(text, SWITCHED, to);
  return text;
};
const attached = (text, name) => linkOf(text, name).attachment.key;

test('a link says which wire and VLAN it hangs on', () => {
  const base = (name) => linkOf(SWITCHED, name).attachment;
  assert.deepEqual([base('irb.10').vlan, base('irb.20').vlan, base('ge-0/0/3.30').vlan, base('ge-0/0/0.0').vlan], [10, 20, 30, null]);
  assert.ok(base('irb.10').lines.includes(2) && base('irb.10').lines.includes(7) && !base('irb.10').lines.includes(8));
  const proofs = [
    ['users l3-interface irb.10\nset vlans guest vlan-id 20\nset vlans guest l3-interface irb.20', 'users l3-interface irb.20\nset vlans guest vlan-id 20\nset vlans guest l3-interface irb.10', 'irb.10'],
    ['members guest', 'members users', 'irb.10'],
    ['members guest', 'members all', 'irb.10'],
    ['members guest', 'members 5-15', 'irb.10'],
    ['users vlan-id 10\n', 'users vlan-id 20\n', 'irb.10'],
    ['unit 30 vlan-id 30', 'unit 30 vlan-id 40', 'ge-0/0/3.30'],
    ['vlan members users\n', 'vlan members users\nset interfaces ge-0/0/1 unit 0 family ethernet-switching filter input F\nset firewall family ethernet-switching filter F term t then discard\n', 'irb.10'],
    ['vlan members users\n', 'vlan members users\nset vlans users forwarding-options filter input F\nset firewall family ethernet-switching filter F term t then discard\n', 'irb.10'],
    ['vlan members users\n', 'vlan members users\nset interfaces ge-0/0/1 native-vlan-id 10\n', 'irb.10'],
    ['set interfaces ge-0/0/0 unit 0', 'set interfaces ge-0/0/0 gigether-options redundant-parent reth0\nset interfaces ge-0/0/0 unit 0', 'ge-0/0/0.0'],
  ];
  for (const [from, to, name] of proofs) assert.notEqual(attached(changed(from, to), name), attached(SWITCHED, name), to);
  assert.equal(attached(changed('set vlans guest', 'set vlans users description x\nset vlans guest'), 'irb.10'), attached(SWITCHED, 'irb.10'));
});

test('an irb with no VLAN or no port that is up is down', () => {
  const up = (text) => linkOf(text, 'irb.10').enabled;
  assert.equal(up(SWITCHED), true);
  assert.equal(up(changed('set vlans users l3-interface irb.10\n', '')), false);
  assert.equal(up(changed('set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members users\n', '')), false);
  assert.equal(up(`${SWITCHED}set interfaces ge-0/0/1 disable\n`), false);
  assert.equal(up(`${SWITCHED}set interfaces ge-0/0/1 unit 0 disable\n`), false);
  // Where a group was not applied it may hold the port.
  assert.equal(up(`${changed('set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members users\n', '')}set apply-groups nowhere\n`), true);
  // A tunnel's peer is its wire.
  const tunnel = (peer) => `${SWITCHED}set interfaces st0 unit 0 family inet\nset security zones security-zone trust interfaces st0.0\nset security ike gateway g address ${peer}\nset security ipsec vpn v bind-interface st0.0\nset security ipsec vpn v ike gateway g\n`;
  assert.notEqual(attached(tunnel('192.0.2.1'), 'st0.0'), attached(tunnel('192.0.2.2'), 'st0.0'));
});

test('switching between ports without a routed interface blocks "same" when it changes', () => {
  const l2 = (text) => read(text).notUnderstood.filter((each) => /switches between ports/.test(each.text));
  const lan = `${SWITCHED}set vlans lab vlan-id 50
set interfaces ge-0/0/4 unit 0 family ethernet-switching vlan members lab
`;
  assert.equal(l2(lan).length, 0);
  const two = `${lan}set interfaces ge-0/0/5 unit 0 family ethernet-switching vlan members lab\n`;
  assert.deepEqual(l2(two).map((each) => each.scope), ['links']);
  assert.notEqual(l2(two)[0].key, l2(two.replace('ge-0/0/5 unit', 'ge-0/0/6 unit'))[0].key);
  // What has nothing to do with switching leaves the key alone.
  assert.equal(l2(two)[0].key, l2(`${two}set security address-book global address other 10.0.7.0/24\n`)[0].key);
});

test('what decides how equal routes share traffic is in the tie key', () => {
  const tie = (more) => small(more).tieKey;
  assert.ok(tie('').startsWith('srx:'));
  const spread = 'set routing-options forwarding-table export lb\nset policy-options policy-statement lb then load-balance per-packet\n';
  assert.notEqual(tie(spread), tie(''));
  assert.notEqual(tie(spread), tie(spread.replace('per-packet', 'consistent-hash')));
  assert.notEqual(tie('set forwarding-options hash-key family inet layer-3\n'), tie(''));
  assert.notEqual(tie('set forwarding-options enhanced-hash-key family inet incoming-interface-index\n'), tie(''));
  assert.equal(tie('set security address-book global address other 10.0.7.0/24\n'), tie(''));
});

test('statements that change what happens to transit traffic are not passed over', () => {
  const scopes = (more) => small(`${more}\n`).notUnderstood.map((each) => each.scope);
  assert.deepEqual(scopes('set security group-vpn member ipsec vpn g ike-gateway x'), ['policy']);
  assert.deepEqual(scopes('set security zones security-zone trust enable-reverse-reroute'), ['links']);
  assert.deepEqual(scopes('set protocols mpls label-switched-path p to 192.0.2.1 install 10.9.0.0/16'), ['routes']);
  assert.deepEqual(scopes('set event-options policy p then event-script x.slax'), ['policy']);
  assert.deepEqual(scopes('set dynamic-profiles d interfaces pp0 unit 0 family inet'), ['policy']);
  const pool = `set security nat source pool p address 192.0.2.1/32
set security nat source pool p overflow-pool interface
set security nat source rule-set r from zone trust
set security nat source rule-set r to zone untrust
set security nat source rule-set r rule a match source-address 10.0.1.0/24
set security nat source rule-set r rule a then source-nat pool p`;
  assert.ok(small(`${pool}\n`).snat[0].unread.length > 0);
  const noted = small('set security nat proxy-ndp interface ge-0/0/0.0 address 2001:db8::5/128\nset applications application x protocol tcp destination-port 21 application-protocol ftp\n')
    .notCompared.map((each) => each.what).sort();
  assert.deepEqual(noted, ['ALG settings', 'proxy NDP']);
});

// ---------------------------------------------------------------- no config text is shown

const MARK = 'Zz9MARKER';
const printed = (text) => {
  try {
    return JSON.stringify(read(text), (key, value) => (key === 'key' ? undefined : typeof value === 'bigint' ? String(value) : value));
  } catch (error) {
    return error.message;
  }
};

test('no secret and no unknown value reaches anything that is shown', () => {
  const secrets = [
    `set interfaces pp0 unit 0 ppp-options chap default-chap-secret "${MARK}"`,
    `set interfaces pp0 unit 0 ppp-options pap local-name me local-password "${MARK}"`,
    `set interfaces pp0 unit 0 ppp-options pap local-password "${MARK}\n${MARK}"`,
    `set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24 shiny ${MARK}`,
    `set security ike policy p pre-shared-key ascii-text "${MARK}"`,
    `set security forwarding-options family inet6 mode ${MARK}`,
    `set routing-options static route 10.5.0.0/16 next-hop 203.0.113.1 shiny ${MARK}`,
    `set shiny thing secret ${MARK}`,
    `set security policies from-zone trust to-zone untrust policy m match source-address any destination-address any application any shiny ${MARK}`,
    `deactivate interfaces pp0 unit 0 ppp-options pap local-password ${MARK}`,
    `interfaces pp0 { unit 0 { ppp-options { pap { local-password "${MARK};\n} ${MARK}"; } } } }`,
    `set interfaces pp0 unit 0 ppp-options pap local-password "${MARK}`,
    `${MARK}" is the end of it`,
  ];
  for (const line of secrets) {
    const curly = line.startsWith('interfaces');
    const base = curly ? 'interfaces { ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } } }\nsecurity { zones { security-zone trust { interfaces { ge-0/0/1.0; } } } }\n' : BASE;
    assert.equal(printed(`${base}${line}\n`).includes(MARK), false, line);
  }
  assert.ok(small(`${secrets[0]}\n`).notUnderstood.some((each) => each.text === 'interfaces pp0 unit 0 ppp-options …'));
  // What is not shown still tells two configs apart.
  assert.notDeepEqual(keysOf(`${secrets[0]}\n`), keysOf(`${secrets[0].replace(MARK, 'other')}\n`));
});

test('an invented statement beside any line of the sample shows no value', () => {
  for (const file of ['office.srx.set', 'office.srx.conf']) {
    const lines = sample(file).split('\n');
    lines.forEach((line, at) => {
      const words = line.trim().split(' ');
      // After every word of a set line, and as a line of its own in the curly form.
      const added = line.startsWith('set ') ? words.slice(1).map((_, n) => `${words.slice(0, n + 1).join(' ')} invented-word ${MARK}`) : [`invented-word ${MARK};`];
      for (const each of new Set(added)) {
        const text = [...lines.slice(0, at + 1), each, ...lines.slice(at + 1)].join('\n');
        assert.equal(printed(text).includes(MARK), false, `${file} ${at + 1}: ${each}`);
      }
    });
  }
});

test('flow settings are listed as not compared, apart from those that only time sessions out', () => {
  const listed = (more) => small(more).notCompared.filter((each) => each.what === 'flow settings, such as SYN checks and unrequested DNS replies');
  for (const line of ['allow-dns-reply', 'tcp-session no-syn-check', 'tcp-session rst-invalidate-session', 'allow-embedded-icmp', 'shiny', 'tcp-mss all-tcp mss 1300']) {
    assert.equal(listed(`set security flow ${line}\n`).length, 1, line);
  }
  const both = listed('set security flow allow-dns-reply\nset security flow tcp-session no-syn-check\n');
  assert.deepEqual([both.length, both[0].lines.length], [1, 2]);
  for (const line of ['aging early-ageout 10', 'tcp-session tcp-initial-timeout 30', 'tcp-session time-wait-state session-timeout 60']) {
    assert.equal(listed(`set security flow ${line}\n`).length, 0, line);
  }
});

test('a key is the text itself, not a sum of it', () => {
  // Two names of one length that made equal keys while keys were two 32-bit multiply-xor sums of the text.
  const first = 'kxutuovyffrpmnptuvihpxltkxutuooacdhldijxqpihpxltkxutuovyffrpmnptuvihpxltkxutuovyffrpmnptuvihpxltkxutuooacdhldijxqp';
  const second = 'kxutuovyffrpmnptuvihpxltojcejcvyffrpdijxqpihpxltojcejcvyffrpdijxqpyfruwdkxutuovyffrpdijxqpyfruwdojcejcvyffrpmnptuv';
  const config = (name) => `set interfaces ge-0/0/1 encapsulation ${name}\n`;
  const key = (name) => small(config(name)).links.find((link) => link.name === 'ge-0/0/1.0').attachment.key;
  assert.notEqual(key(first), key(second));
  // Which config is read first does not matter.
  const again = [key(second), key(first)];
  assert.deepEqual([key(second), key(first)], again);
  const unread = `${policy('p', 'match shiny x')}set routing-options static route 10.5.0.0/16 next-hop 192.0.2.99\nset protocols ospf area 0 interface all\n`;
  assert.deepEqual(keysOf(unread), keysOf(unread));
  assert.deepEqual(small(unread).learnsRoutes, small(unread).learnsRoutes);
});

test('an irb stays up when anything this reader does not know could put a port into its VLAN', () => {
  const empty = SWITCHED.replace('set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members users\n', 'set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members guest\n');
  const up = (more) => linkOf(empty + more, 'irb.10').enabled;
  assert.equal(up(''), false);
  for (const line of ['protocols dot1x authenticator interface ge-0/0/1.0 guest-vlan users', 'protocols dot1x authenticator interface ge-0/0/1.0 server-fail vlan-name users',
    'protocols dot1x authenticator interface ge-0/0/1.0 supplicant multiple', 'switch-options voip interface ge-0/0/1.0 vlan users',
    'ethernet-switching-options voip interface ge-0/0/1.0 vlan users', 'protocols mvrp interface all', 'vlans users shiny',
    'interfaces ge-0/0/1 unit 0 family ethernet-switching shiny']) assert.equal(up(`set ${line}\n`), true, line);
  for (const line of ['protocols rstp interface all', 'protocols ospf area 0 interface irb.20', 'protocols l2-learning global-mode switching',
    'interfaces ge-0/0/1 description x', 'interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access']) assert.equal(up(`set ${line}\n`), false, line);
});

test('a forwarding-table export policy that does more than share load is not understood', () => {
  const policyOf = (then) => `set routing-options forwarding-table export p\nset policy-options policy-statement p term a from route-filter 0.0.0.0/0 exact\nset policy-options policy-statement p term a then ${then}\n`;
  const found = (text) => small(text).notUnderstood.filter((each) => each.scope === 'routes');
  for (const then of ['load-balance per-packet', 'load-balance consistent-hash', 'accept']) assert.equal(found(policyOf(then)).length, 0, then);
  for (const then of ['reject', 'next policy', 'next-hop discard']) assert.equal(found(policyOf(then)).length, 1, then);
  assert.notEqual(found(policyOf('reject'))[0].key, found(policyOf('reject').replace('0.0.0.0/0', '10.0.0.0/8'))[0].key);
  assert.equal(found('set routing-options forwarding-table export missing\n').length, 1);
  assert.equal(found('set routing-options forwarding-table export [ q p ]\n' + policyOf('accept')).length, 1);
});

test('what has no effect on which wire and VLAN a link is on stays out of the attachment key', () => {
  const same = (from, to, name = 'irb.10') => assert.equal(attached(changed(from, to), name), attached(SWITCHED, name), to);
  // A renamed VLAN.
  const renamed = SWITCHED.replaceAll('vlans users ', 'vlans staff ').replace('members users', 'members staff');
  assert.equal(attached(renamed, 'irb.10'), attached(SWITCHED, 'irb.10'));
  same('members users', 'members 10');
  same('members users\n', 'members users\nset interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access\n');
  for (const line of ['ge-0/0/1 traps', 'ge-0/0/1 speed 1g', 'ge-0/0/1 link-mode full-duplex', 'ge-0/0/1 mtu 9014', 'ge-0/0/1 ether-options speed 1g',
    'ge-0/0/1 unit 0 traps']) same('members users\n', `members users\nset interfaces ${line}\n`);
  same('members users\n', 'members users\nset protocols rstp interface ge-0/0/1 edge\n');
  same('set interfaces ge-0/0/0 unit 0', 'set interfaces ge-0/0/0 unit 0 family inet mtu 1400\nset interfaces ge-0/0/0 unit 0', 'ge-0/0/0.0');
  // A mode that is not the default stays in.
  assert.notEqual(attached(changed('members users\n', 'members users\nset interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk\n'), 'irb.10'), attached(SWITCHED, 'irb.10'));
  for (const line of ['ge-0/0/1 mtu 9014', 'ge-0/0/0 unit 0 family inet mtu 1400']) {
    assert.ok(read(`${SWITCHED}set interfaces ${line}\n`).notCompared.some((each) => each.what === 'interface MTU'), line);
  }
});

test('a redundant interface hangs on the chassis cluster too', () => {
  const reth = (more) => attached(`${SWITCHED}set interfaces reth0 unit 0 family inet address 192.0.2.1/24\nset security zones security-zone trust interfaces reth0.0\n${more}`, 'reth0.0');
  assert.notEqual(reth('set chassis cluster reth-count 2\n'), reth('set chassis cluster reth-count 1\n'));
  assert.notEqual(reth('set chassis cluster reth-count 2\n'), reth(''));
});

const NAMES = ['disable', 'interface', 'vlan', 'reject', 'members', 'description', 'l3-interface', 'filter', 'vxlan', 'then', '802.3ad'];
// SWITCHED with a port filter and an applied group, so that there is one of every kind of name to choose.
const NAMED_SWITCHED = `${SWITCHED}set interfaces ge-0/0/1 unit 0 family ethernet-switching filter input FF
set firewall family ethernet-switching filter FF term t then accept
set groups GG interfaces ge-0/0/0 description uplink
set apply-groups GG
set security policies from-zone trust to-zone untrust policy PP match source-address any
set security policies from-zone trust to-zone untrust policy PP match destination-address any
set security policies from-zone trust to-zone untrust policy PP match application any
set security policies from-zone trust to-zone untrust policy PP then permit
`;
const renamedTo = (names) => Object.entries(names).reduce((text, [from, to]) => text.replace(new RegExp(`(?<![\\w-])${from}(?![\\w-])`, 'g'), to), NAMED_SWITCHED);
const withoutKeys = (model) => JSON.stringify(model, (name, value) => (name === 'key' || name === 'tieKey' ? undefined : typeof value === 'bigint' ? String(value) : value));

test('VLANs named like keywords are read like any other', () => {
  for (const [at, users] of NAMES.entries()) {
    const guest = NAMES[(at + 1) % NAMES.length];
    // Only the VLAN names change, at the places where a name stands.
    const text = NAMED_SWITCHED.replace(/^(set vlans |.*vlan members )(users|guest)\b/gm, (all, head, name) => head + (name === 'users' ? users : guest));
    assert.deepEqual(read(text), read(NAMED_SWITCHED), `${users}, ${guest}`);
  }
});

test('filters, groups and policies named like keywords change only the names', () => {
  for (const name of NAMES) {
    for (const [placeholder, label] of [['FF', 'filter'], ['GG', 'group'], ['PP', 'policy']]) {
      const expected = withoutKeys(read(NAMED_SWITCHED)).replaceAll(placeholder, name);
      assert.equal(withoutKeys(read(renamedTo({ [placeholder]: name }))), expected, `${label} ${name}`);
    }
  }
});

test('a group that nothing applies says nothing', () => {
  const leased = `${SWITCHED}set interfaces ge-0/0/4 unit 0 family inet dhcp\n`;
  const unused = `set groups unused routing-options forwarding-table export NOPE
set groups unused routing-options static route 0.0.0.0/0 metric 7
set groups unused system services dhcp-local-server group g interface ge-0/0/1.0
set policy-options policy-statement NOPE then reject
`;
  const plain = read(`${leased}set policy-options policy-statement NOPE then reject\n`);
  const grouped = read(leased + unused);
  assert.deepEqual(grouped.notUnderstood, plain.notUnderstood);
  assert.equal(grouped.tieKey, plain.tieKey);
  assert.equal(grouped.learnsRoutes.key, plain.learnsRoutes.key);
  assert.deepEqual(grouped.links.map((link) => link.attachment), plain.links.map((link) => link.attachment));
});

test('only the forwarding table of the main table and of the chosen instance counts', () => {
  const other = `${SWITCHED}set routing-instances other instance-type virtual-router
set routing-instances other routing-options forwarding-table export NOPE
set policy-options policy-statement NOPE then reject
`;
  assert.deepEqual(read(other).notUnderstood.filter((each) => each.scope === 'routes'), []);
});

test('an unknown word at the top level is not shown', () => {
  const SECRET = 'markersecret';
  const curly = 'interfaces { ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } } }\nsecurity { zones { security-zone trust { interfaces { ge-0/0/1.0; } } } }\n';
  for (const [base, added] of [[BASE, `set ${SECRET} foo`], [BASE, `deactivate ${SECRET} foo`], [curly, `${SECRET};`], [curly, `${SECRET} { foo; }`]]) {
    const firewall = read(`${base}${added}\n`);
    const line = base.split('\n').length;
    assert.equal(printed(`${base}${added}\n`).includes(SECRET), false, added);
    assert.ok(firewall.notUnderstood.some((each) => each.line === line && /^(deactivate )?a top-level statement that is not known$/.test(each.text)), added);
  }
  for (const text of [`set ${SECRET} foo\n`, `${SECRET};\n`, `${SECRET} {\n`, `${SECRET}\n`, `set ${SECRET} "foo\n`, `delete ${SECRET}\n`]) {
    assert.throws(() => read(text), (error) => !error.message.includes(SECRET), text);
  }
});

test('an apply-path that reads groups sees the ones that nothing applies', () => {
  for (const path of ['groups <*> system ntp server <*>', '<*> <*> system ntp server <*>']) {
    const config = (server) => `set groups unused system ntp server ${server}\nset policy-options prefix-list ntp apply-path "${path}"\n`
      + 'set security policies from-zone trust to-zone untrust policy m match source-address any destination-address any application any shiny x\n';
    assert.notDeepEqual(keysOf(config('10.9.9.1')), keysOf(config('10.9.9.2')), path);
  }
});

test('renaming a VLAN that 802.1X or a voice VLAN names does not change an attachment', () => {
  for (const statement of [
    'protocols dot1x authenticator interface ge-0/0/1.0 guest-vlan guest',
    'protocols dot1x authenticator interface ge-0/0/1.0 server-reject-vlan guest',
    'protocols dot1x authenticator interface ge-0/0/1.0 server-fail vlan-name guest',
    'protocols dot1x authenticator interface ge-0/0/1.0 server-fail-voip vlan-name guest',
    'protocols dot1x authenticator static 00:00:5e:00:53:01/48 vlan-assignment guest',
    'switch-options voip interface ge-0/0/1.0 vlan guest',
    'ethernet-switching-options voip interface access-ports vlan guest',
  ]) {
    const text = `${SWITCHED}set ${statement}\n`;
    const renamed = text.replace(/\bguest$/gm, 'visitors').replace(/^set vlans guest /gm, 'set vlans visitors ').replace(/members guest$/gm, 'members visitors');
    assert.deepEqual(read(renamed).links.map((link) => link.attachment.key), read(text).links.map((link) => link.attachment.key), statement);
  }
});
