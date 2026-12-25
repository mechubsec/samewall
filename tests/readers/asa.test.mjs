import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readAsa } from '../../src/readers/asa.js';
import { compareFirewalls } from '../../src/compare.js';
import { toJson, toMarkdown, toText } from '../../src/report.js';
import { ANY4, ANY6, checkModel, ReaderError, variableName } from '../../src/model.js';
import { formatIp, formatRange, parseIp } from '../../src/ip.js';

// Packet tests run once the oracle (another task) is on the branch.
const oracle = await import('../../src/oracle.js').catch(() => null);
const packetTest = (name, body) => test(name, { skip: !oracle && 'src/oracle.js is not on this branch yet' }, body);

/** What happens to one new TCP session: 'drop', or 'link destination:port[ from source]'. */
function outcomeOf(firewall, from, source, destination, port, { sourcePort = 40000, holds = [] } = {}) {
  const ids = new Map(firewall.links.map((link, i) => [link.name, i]));
  const sent = parseIp(destination);
  const { outcome } = oracle.outcomeOf(firewall, 'left', ids, {
    ingress: ids.get(from), egress: 0, protocol: 6, family: sent.family, source: parseIp(source).value, sourcePort,
    destination: sent.value, destinationPort: port, conditions: new Map(holds.map((key) => [variableName('left', 'rule', { key, shared: true }), true])),
  });
  if (outcome.kind !== 'forward') return outcome.kind;
  const to = formatIp({ family: sent.family, value: sent.value + outcome.destination.offset });
  return `${firewall.links[outcome.egress].name} ${to}:${port + outcome.destination.portOffset}${outcome.source ? ` from ${outcome.source}` : ''}`;
}

const office = readFileSync(new URL('../samples/office.asa.cfg', import.meta.url), 'utf8');
const show = (ranges) => ranges.map(formatRange);
const ports = (match) => match.services.terms.map(({ protocol, destinationPorts, icmp }) => (icmp ? `${protocol}:icmp${icmp.type}` : destinationPorts ? `${protocol}:${destinationPorts.join('-')}` : String(protocol)));

/** A small config: two interfaces plus whatever the test adds. */
const config = (extra = '', interfaces = '') => `ASA Version 9.18(4)
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
${interfaces}${extra}
: end
`;
const dmz = `interface GigabitEthernet0/2
 nameif dmz
 security-level 50
 ip address 10.0.2.1 255.255.255.0
`;
const rulesOf = (text, stage = 0) => readAsa(text).stages[stage].rules;

test('office: links, routes, no unread and nothing not understood', () => {
  const firewall = checkModel(readAsa(office));
  assert.deepEqual(firewall.notUnderstood, []);
  assert.ok(firewall.stages.every((stage) => stage.rules.every((rule) => rule.unread.length === 0)));
  assert.equal(firewall.name, 'office');
  assert.deepEqual(firewall.links.map((link) => [link.name, link.kind, link.addresses.length]), [['outside', 'port', 2], ['users', 'port', 2], ['servers', 'port', 1], ['guest', 'port', 1], ['vpn', 'tunnel', 0]]);
  assert.deepEqual(firewall.routes.map((route) => [route.family, route.prefix.length, route.out, route.nextHop, route.preference]),
    [[4, 0, 'outside', '203.0.113.1', 1], [4, 16, 'vpn', null, 1], [6, 0, 'outside', '2001:db8:ffff::1', 1]]);
});

test('office: the rules, in order, with exact ranges and services', () => {
  const rules = rulesOf(office);
  const summary = rules.map((rule) => [rule.name, rule.in.join(), rule.action, show(rule.match.source.ranges).join(), show(rule.match.destination.ranges).join(), ports(rule.match).join()]);
  const all4 = '0.0.0.0/0';
  assert.deepEqual(summary, [
    ['OUTSIDE-IN line 1', 'outside', 'permit', all4, '10.1.20.10', '6:443-443'],
    ['OUTSIDE-IN line 2', 'outside', 'permit', '198.51.100.128/26', '10.1.20.10', '6:22-22'],
    ['OUTSIDE-IN line 3', 'outside', 'permit', '198.51.100.128/26', '10.1.20.20', '6:22-22'],
    ['USERS-IN line 1', 'users', 'drop', '10.1.10.200', all4, 'any'],
    ['USERS-IN line 2', 'users', 'permit', '10.1.10.0/24', '10.1.20.10', '6:22-22,6:443-443'],
    ['USERS-IN line 3', 'users', 'permit', '10.1.10.0/24', '10.1.20.20', '6:445-445'],
    ['USERS-IN line 4', 'users', 'permit', '10.1.10.0/24', '10.9.0.0/16', 'any'],
    ['USERS-IN line 5', 'users', 'drop', '10.1.10.0/24', '10.1.10.0/24,10.1.20.0/24,10.1.30.0/24,10.9.0.0/16', 'any'],
    ['USERS-IN line 6', 'users', 'permit', '10.1.10.0/24', all4, '6:80-80,6:443-443,17:443-443'],
    ['USERS-IN line 7', 'users', 'permit', '10.1.10.0/24', all4, '6:53-53,17:53-53,17:123-123'],
    ['USERS-IN line 8', 'users', 'permit', '10.1.10.0/24', all4, '1:icmp8'],
    ['USERS-IN line 9', 'users', 'permit', '2001:db8:1:10::/64', '::/0', '6:443-443'],
    ['SERVERS-IN line 1', 'servers', 'permit', '10.1.20.16/28', '198.51.100.0/24', '6:443-443'],
    ['GUEST-IN line 1', 'guest', 'drop', '10.1.30.0/24', '10.1.10.0/24,10.1.20.0/24,10.1.30.0/24,10.9.0.0/16', 'any'],
    ['GUEST-IN line 2', 'guest', 'permit', '10.1.30.0/24', all4, '6:80-80,6:443-443,6:53-53,17:53-53'],
    ['VPN-IN line 1', 'vpn', 'permit', '10.9.0.0/16', '10.1.20.10', '6:443-443'],
    ['VPN-IN line 2', 'vpn', 'permit', '10.9.5.0/24', '10.1.10.50-10.1.10.80', '6:3389-3389'],
  ]);
  assert.ok(rules.every((rule) => rule.match.destinationView === 'translated'));
});

packetTest('office: packets through NAT, access lists and reverse-path check', () => {
  const firewall = readAsa(office);
  const send = (from, source, destination, port, extra) => outcomeOf(firewall, from, source, destination, port, extra);
  assert.equal(send('outside', '192.0.2.9', '203.0.113.3', 443), 'servers 10.1.20.10:443');
  assert.equal(send('outside', '198.51.100.130', '203.0.113.3', 8443), 'servers 10.1.20.10:22');
  assert.equal(send('outside', '192.0.2.9', '203.0.113.3', 8443), 'drop');
  assert.equal(send('outside', '198.51.100.130', '203.0.113.4', 22), 'servers 10.1.20.20:22');
  assert.equal(send('outside', '192.0.2.9', '10.1.20.10', 443), 'drop');
  assert.equal(send('outside', '198.51.100.130', '10.1.20.20', 22), 'drop');
  assert.equal(send('users', '10.1.10.5', '192.0.2.9', 443), 'outside 192.0.2.9:443 from 203.0.113.2');
  assert.equal(send('users', '10.1.10.200', '192.0.2.9', 443), 'drop');
  assert.equal(send('users', '10.1.10.5', '10.1.20.20', 443), 'drop');
  assert.equal(send('guest', '10.1.30.5', '10.1.20.10', 443), 'drop');
  assert.equal(send('guest', '10.1.30.5', '192.0.2.9', 443), 'outside 192.0.2.9:443 from 203.0.113.2');
  assert.equal(send('users', '10.1.10.5', '10.1.20.10', 22), 'servers 10.1.20.10:22');
  assert.equal(send('servers', '10.1.20.17', '198.51.100.7', 443), 'outside 198.51.100.7:443 from 203.0.113.2');
  assert.equal(send('servers', '10.1.20.10', '198.51.100.7', 443), 'drop');
  assert.equal(send('outside', '198.51.100.130', '10.1.20.10', 22), 'drop');
  assert.equal(send('servers', '10.1.20.20', '198.51.100.7', 443), 'outside 198.51.100.7:443 from 203.0.113.4');
  assert.equal(send('vpn', '10.9.5.4', '10.1.10.60', 3389), 'users 10.1.10.60:3389');
  assert.equal(send('users', '10.1.10.5', '10.9.1.1', 8080), 'vpn 10.9.1.1:8080');
  assert.equal(send('users', '2001:db8:1:10::5', '2001:db8:beef::1', 443), 'outside 2001:db8:beef::1:443');
});

packetTest('no access list: higher to lower only; equal levels need same-security-traffic', () => {
  const plain = readAsa(config('', dmz));
  assert.deepEqual(plain.stages[0].otherwise, [
    { in: ['inside'], out: ['outside', 'dmz'], action: 'permit' },
    { in: ['dmz'], out: ['outside'], action: 'permit' },
    { in: 'any', out: 'any', action: 'drop' },
  ]);
  const equal = dmz.replace('security-level 50', 'security-level 100');
  const list = 'access-list A extended permit ip any any\naccess-group A in interface inside';
  assert.equal(outcomeOf(readAsa(config(list, equal)), 'inside', '10.0.0.5', '10.0.2.5', 80), 'drop');
  const allowed = `same-security-traffic permit inter-interface\n${list}`;
  assert.equal(outcomeOf(readAsa(config(allowed, equal)), 'inside', '10.0.0.5', '10.0.2.5', 80), 'dmz 10.0.2.5:80');
  assert.equal(outcomeOf(readAsa(config('same-security-traffic permit inter-interface', equal)), 'dmz', '10.0.2.5', '10.0.0.5', 80), 'inside 10.0.0.5:80');
});

packetTest('interface list, then global list, then deny; a global list ends the security-level permit', () => {
  const text = config(`access-list IN extended deny tcp any any eq 22
access-list IN extended permit tcp any any eq 80
access-list G extended permit tcp any any eq 22
access-list G extended permit tcp any any eq 443
access-group IN in interface inside
access-group G global`, dmz);
  const firewall = readAsa(text);
  assert.deepEqual(rulesOf(text).map((rule) => [rule.name, rule.in]), [['IN line 1', ['inside']], ['IN line 2', ['inside']], ['G line 1', 'any'], ['G line 2', 'any']]);
  assert.deepEqual(firewall.stages[0].otherwise, [{ in: 'any', out: 'any', action: 'drop' }]);
  const send = (from, source, port) => outcomeOf(firewall, from, source, '192.0.2.9', port);
  assert.equal(send('inside', '10.0.0.5', 22), 'drop');
  assert.equal(send('inside', '10.0.0.5', 80), 'outside 192.0.2.9:80');
  assert.equal(send('inside', '10.0.0.5', 443), 'outside 192.0.2.9:443');
  assert.equal(send('dmz', '10.0.2.5', 80), 'drop');
  assert.equal(send('dmz', '10.0.2.5', 22), 'outside 192.0.2.9:22');
});

packetTest('outbound list is a second stage and does not touch other interfaces', () => {
  const firewall = readAsa(config('access-list O extended permit tcp any any eq 80\naccess-group O out interface outside', dmz));
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '192.0.2.9', 80), 'outside 192.0.2.9:80');
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '192.0.2.9', 81), 'drop');
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '10.0.2.5', 81), 'dmz 10.0.2.5:81');
});

test('line numbers count remarks and inactive entries; unbound lists do nothing', () => {
  const text = config(`access-list A remark first
access-list A extended permit tcp any any eq 1 inactive
access-list A extended permit tcp any any eq 2 log debugging interval 60
access-list UNUSED extended permit ip any any
access-group A in interface inside`);
  assert.deepEqual(rulesOf(text).map((rule) => rule.name), ['A line 3']);
});

test('a missing access list or interface in access-group is reported', () => {
  const firewall = readAsa(config('access-group NOPE in interface inside'));
  assert.equal(firewall.notUnderstood.length, 1);
  assert.equal(firewall.notUnderstood[0].scope, 'policy');
});

test('any, any4, any6, names, port operators, object groups, protocol and ICMP groups', () => {
  const rules = rulesOf(config(`names
name 10.0.0.7 printer
object-group protocol TU
 protocol-object tcp
 protocol-object udp
object-group icmp-type PING
 icmp-object echo
 icmp-object echo-reply
object-group network INNER
 network-object host printer
object-group network OUTER
 group-object INNER
 network-object 10.0.9.0 255.255.255.0
 network-object 2001:db8::/64
access-list A extended permit tcp any4 any6 lt 1024
access-list A extended permit udp object-group OUTER neq 53 any
access-list A extended permit object-group TU host printer any range 5000 5001
access-list A extended permit icmp any any object-group PING
access-list A extended permit icmp6 any6 any6 echo
access-list A extended permit 47 any any
access-group A in interface inside`));
  assert.deepEqual(show(rules[0].match.source.ranges), ['0.0.0.0/0']);
  assert.deepEqual(show(rules[0].match.destination.ranges), ['::/0']);
  assert.deepEqual(ports(rules[0].match), ['6:0-1023']);
  assert.deepEqual(show(rules[1].match.source.ranges), ['10.0.0.7', '10.0.9.0/24', '2001:db8::/64']);
  assert.deepEqual(rules[1].match.services.terms.map((each) => [each.sourcePorts, each.destinationPorts]), [[[0, 52], null], [[54, 65535], null]]);
  assert.deepEqual(rules[1].match.destination.ranges, [ANY4, ANY6]);
  assert.deepEqual(ports(rules[2].match), ['6:5000-5001', '17:5000-5001']);
  assert.deepEqual(ports(rules[3].match), ['1:icmp8', '1:icmp0']);
  assert.deepEqual(ports(rules[4].match), ['58:icmp128']);
  assert.deepEqual(ports(rules[5].match), ['47']);
});

test('time range, user and fqdn narrow a rule with conditions', () => {
  const rules = rulesOf(config(`dns domain-lookup outside
time-range WORK
 periodic weekdays 8:00 to 17:00
object network SITE
 fqdn v4 updates.example.com
access-list A extended permit tcp user LOCAL\\alex any object SITE eq 443 time-range WORK
access-group A in interface inside`));
  assert.deepEqual(rules[0].match.conditions.map((list) => list[0].key), ['asa:identity:["user LOCAL\\\\alex"]', 'schedule:weekly friday=08:00-17:00;monday=08:00-17:00;thursday=08:00-17:00;tuesday=08:00-17:00;wednesday=08:00-17:00']);
  assert.deepEqual(rules[0].match.destination.conditions.map((each) => [each.key, each.assumption]), [['fqdn:updates.example.com', true]]);
  assert.deepEqual(rules[0].match.families, [4]);
});

test('object NAT is ordered static first, then fewest addresses, lowest address, name', () => {
  const firewall = readAsa(config(`object network b-net
 subnet 10.0.0.0 255.255.255.0
 nat (inside,outside) dynamic interface
object network z-host
 host 10.0.0.9
 nat (inside,outside) static 192.0.2.9
object network y-host
 host 10.0.0.8
 nat (inside,outside) static 192.0.2.8
object network a-dyn
 host 10.0.0.3
 nat (inside,outside) dynamic 192.0.2.3`));
  assert.deepEqual(firewall.snat.map((rule) => rule.name), ['object nat y-host', 'object nat z-host', 'object nat a-dyn', 'object nat b-net']);
});

packetTest('manual, object, after-auto sections; identity NAT before PAT exempts', () => {
  const firewall = readAsa(config(`object network LAN
 subnet 10.0.0.0 255.255.255.0
 nat (inside,outside) dynamic interface
object network FAR
 subnet 198.51.100.0 255.255.255.0
route outside 0.0.0.0 0.0.0.0 192.0.2.254
nat (inside,outside) source static LAN LAN destination static FAR FAR no-proxy-arp route-lookup
nat (inside,outside) after-auto source dynamic any interface`));
  assert.deepEqual(firewall.snat.map((rule) => [rule.name, rule.to.kind]), [['manual nat 1', 'none'], ['manual nat 1 (reverse)', 'none'], ['object nat LAN', 'egress-address'], ['after-auto nat 2', 'egress-address']]);
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '198.51.100.5', 80), 'outside 198.51.100.5:80');
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '203.0.113.5', 80), 'outside 203.0.113.5:80 from 192.0.2.1');
  assert.deepEqual(firewall.dnat[0].originalOut, ['outside']);
  assert.equal(firewall.dnat[0].forcesOut, null);
});

packetTest('twice NAT forces the egress interface, with port translation', () => {
  const firewall = readAsa(config(`object network SRV
 host 10.0.2.10
object network SEEN
 host 203.0.113.50
object service S80
 service tcp destination eq 80
object service S8080
 service tcp destination eq 8080
access-list A extended permit tcp any host 10.0.2.10 eq 80
access-group A in interface inside
nat (inside,dmz) source static any any destination static SEEN SRV service S8080 S80`, dmz));
  assert.equal(firewall.dnat[0].forcesOut, 'dmz');
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '203.0.113.50', 8080), 'dmz 10.0.2.10:80');
});

packetTest('static port translation works both ways; dynamic pool; inactive NAT is skipped', () => {
  const firewall = readAsa(config(`object network WEB
 host 10.0.0.10
 nat (inside,outside) static interface service tcp 80 8080
object network POOL
 range 192.0.2.20 192.0.2.30
nat (inside,outside) source dynamic any POOL inactive
nat (inside,outside) after-auto source dynamic any pat-pool POOL round-robin
access-list A extended permit tcp any host 10.0.0.10 eq 80
access-group A in interface outside
route outside 0.0.0.0 0.0.0.0 192.0.2.254`));
  assert.equal(outcomeOf(firewall, 'outside', '203.0.113.9', '192.0.2.1', 8080), 'inside 10.0.0.10:80');
  assert.equal(outcomeOf(firewall, 'outside', '203.0.113.9', '10.0.0.10', 80), 'drop');
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.10', '203.0.113.9', 5, { sourcePort: 80 }), 'outside 203.0.113.9:5 from 192.0.2.1');
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.11', '203.0.113.9', 5), 'outside 203.0.113.9:5 from 192.0.2.20-192.0.2.30');
});

test('sysopt permit-vpn: a condition lets tunnel traffic skip the list, unless turned off', () => {
  const vpn = `access-list CRYPTO extended permit ip 10.0.0.0 255.255.255.0 198.51.100.0 255.255.255.0
crypto map M 10 match address CRYPTO
crypto map M interface outside
access-list A extended deny ip any any
access-group A in interface outside`;
  const rules = rulesOf(config(vpn));
  assert.equal(rules[0].name, 'VPN bypass on outside 1');
  assert.deepEqual(show(rules[0].match.source.ranges), ['198.51.100.0/24']);
  assert.deepEqual(show(rules[0].match.destination.ranges), ['10.0.0.0/24']);
  assert.equal(rules[0].match.conditions.length, 1);
  assert.deepEqual(rulesOf(config(`no sysopt connection permit-vpn\n${vpn}`)).map((rule) => rule.name), ['A line 1']);
});

test('routes, learned routes, policy routing, shutdown, management-only', () => {
  const firewall = readAsa(config(`route outside 0.0.0.0 0.0.0.0 192.0.2.254 1
route Null0 10.9.0.0 255.255.0.0
router ospf 1
route-map PBR permit 10`, `interface GigabitEthernet0/2
 nameif dmz
 security-level 50
 shutdown
 policy-route route-map PBR
interface Management0/0
 nameif mgmt
 security-level 100
 management-only
 ip address dhcp setroute
`));
  assert.deepEqual(firewall.routes.map((route) => [route.out, route.nextHop]), [['outside', '192.0.2.254'], ['drop', null]]);
  assert.equal(firewall.learnsRoutes.yes, true);
  assert.equal(firewall.steersTraffic.yes, true);
  assert.deepEqual(firewall.links.map((link) => [link.name, link.enabled, link.dynamicAddress]), [['outside', true, false], ['inside', true, false], ['dmz', false, false], ['mgmt', true, true]]);
});

test('a byte order mark, Windows line ends, a prompt and a pager read the same', () => {
  const noisy = `\uFEFFfw1# show running-config\r\n: Saved\r\n${office.replace(/\n/g, '\r\n')}fw1# \r\n`;
  const strip = (firewall) => JSON.stringify(firewall, (key, value) => (key === 'lines' || key === 'line' ? undefined : typeof value === 'bigint' ? String(value) : value));
  assert.equal(strip(readAsa(noisy)), strip(readAsa(office)));
});

test('the wrong thing pasted is a ReaderError', () => {
  for (const text of ['', '%ASA-6-302013: Built inbound TCP connection 1 for outside', office.slice(0, 1500), config().replace('9.18(4)', '8.2(5)'), 'context a\n config-url disk0:/a.cfg\n: end']) {
    assert.throws(() => readAsa(text), ReaderError);
  }
});

test('an undefined object makes the rule unread, not empty; odd names are just text', () => {
  const rules = rulesOf(config(`object network __proto__
 host 10.0.0.5
access-list constructor extended permit ip object __proto__ any
access-list constructor extended permit ip object toString any
access-group constructor in interface inside`));
  assert.deepEqual(show(rules[0].match.source.ranges), ['10.0.0.5']);
  assert.deepEqual(rules[0].unread, []);
  assert.equal(rules[1].unread.length, 1);
  assert.equal(rules[1].unread[0].shared, true);
});

test('invented statements: unread in rules and objects, not understood elsewhere; keys follow definitions', () => {
  const build = (host) => config(`object network H
 host ${host}
access-list A extended permit ip object H any frobnicate
access-group A in interface inside`);
  const key = (host) => rulesOf(build(host))[0].unread[0].key;
  assert.equal(key('10.0.0.5'), key('10.0.0.5'));
  assert.notEqual(key('10.0.0.5'), key('10.0.0.6'));
  assert.equal(rulesOf(config('object network H\n host 10.0.0.5\n wobble\naccess-list A extended permit ip object H any\naccess-group A in interface inside'))[0].unread.length, 1);
  const scopes = (extra, interfaces) => readAsa(config(extra, interfaces)).notUnderstood.map((each) => each.scope);
  assert.deepEqual(scopes('frobnicate everything'), ['policy']);
  assert.deepEqual(scopes('established tcp 80'), ['policy']);
  assert.deepEqual(scopes('nat (inside,outside) source static any any wobble'), ['nat']);
  assert.deepEqual(scopes('object network H\n host 10.0.0.5\n nat (inside,outside) static 192.0.2.9 wobble'), ['nat']);
  assert.deepEqual(scopes('route outside 0.0.0.0 0.0.0.0 192.0.2.254 tunneled'), ['routes']);
  assert.deepEqual(scopes('', `${dmz} frobnicate\n`), ['links']);
});

test('NAT, stages and defaults on the model', () => {
  const firewall = readAsa(office);
  assert.deepEqual(firewall.dnat.map((rule) => [rule.name, rule.in.join(), rule.forcesOut, rule.map.map((piece) => formatIp({ family: 4, value: piece.toLow })).join(), rule.ports.map((piece) => Number(piece.toLow)).join()]), [
    ['object nat WEB-HTTPS (reverse)', 'outside', 'servers', '10.1.20.10', '443'],
    ['object nat WEB-SSH (reverse)', 'outside', 'servers', '10.1.20.10', '22'],
    ['object nat FILE-SERVER (reverse)', 'outside', 'servers', '10.1.20.20', ''],
  ]);
  assert.deepEqual(firewall.snat.map((rule) => [rule.name, rule.in.join(), rule.out.join(), rule.to.kind]), [
    ['object nat WEB-HTTPS', 'servers', 'outside', 'mapped'], ['object nat WEB-SSH', 'servers', 'outside', 'mapped'], ['object nat FILE-SERVER', 'servers', 'outside', 'mapped'],
    ['after-auto nat 1', 'users', 'outside', 'egress-address'], ['after-auto nat 2', 'servers', 'outside', 'egress-address'], ['after-auto nat 3', 'guest', 'outside', 'egress-address'],
  ]);
  const reversePath = firewall.stages.at(-1);
  assert.deepEqual(reversePath.rules.filter((rule) => rule.match.dnat === 'none').map((rule) => [rule.in.join(), rule.out.join(), rule.action, show(rule.match.destination.ranges).join()]), [
    ['outside', 'servers', 'drop', '10.1.20.10'], ['outside', 'servers', 'drop', '10.1.20.10'], ['outside', 'servers', 'drop', '10.1.20.20'], ['outside', 'users', 'drop', '10.1.10.0/24'], ['outside', 'servers', 'drop', '10.1.20.0/24'], ['outside', 'guest', 'drop', '10.1.30.0/24'],
  ]);
  const plain = readAsa(config('access-list O extended permit tcp any any eq 80\naccess-group O out interface outside', dmz));
  assert.deepEqual(plain.stages[0].otherwise, [
    { in: ['inside'], out: ['outside', 'dmz'], action: 'permit' },
    { in: ['dmz'], out: ['outside'], action: 'permit' },
    { in: 'any', out: 'any', action: 'drop' },
  ]);
  assert.deepEqual(plain.stages[1].otherwise, [{ in: 'any', out: ['outside'], action: 'drop' }, { in: 'any', out: 'any', action: 'permit' }]);
  const global = readAsa(config('access-list G extended permit ip any any\naccess-group G global', dmz));
  assert.deepEqual(global.stages[0].otherwise, [{ in: 'any', out: 'any', action: 'drop' }]);
});

test('time ranges are written the shared way, and one that is always on is no condition', () => {
  const keys = (...periods) => rulesOf(config(`time-range T\n${periods.map((each) => ` ${each}`).join('\n')}\naccess-list A extended permit ip any any time-range T\naccess-group A in interface inside`))[0].match.conditions.map((list) => list[0].key);
  assert.deepEqual(keys('periodic daily 9:00 to 17:00'), ['schedule:daily=09:00-17:00']);
  assert.deepEqual(keys('periodic monday friday 9:00 to 17:00'), ['schedule:weekly friday=09:00-17:00;monday=09:00-17:00']);
  assert.deepEqual(keys('absolute start 09:00 24 December 2026 end 09:00 25 December 2026'), ['schedule:once=2026/12/24@09:00-2026/12/25@09:00']);
  assert.deepEqual(keys('periodic daily 0:00 to 23:59'), []);
  assert.deepEqual(keys('periodic monday 8:00 to friday 17:00'), ['asa:schedule:["periodic monday 8:00 to friday 17:00"]']);
});

test('an unreadable NAT rule is the same only with the same NAT table', () => {
  const bad = 'nat (inside,outside) source static any any wobble';
  const other = 'nat (inside,outside) after-auto source dynamic any interface';
  const key = (lines) => readAsa(config(lines.join('\n'))).notUnderstood[0].key;
  assert.equal(key([bad, other]), key([bad, other]));
  assert.notEqual(key([bad, other]), key([other, bad]));
});

test('everyday management lines are not reported, and cut-through proxy is', () => {
  const quiet = readAsa(config(`aaa authentication ssh console LOCAL
aaa authentication login-history
object-group-search access-control
asp rule-engine transactional-commit access-group
no mac-address auto`));
  assert.deepEqual(quiet.notUnderstood, []);
  assert.equal(readAsa(config('aaa authentication match A inside LOCAL')).notUnderstood.length, 1);
});

const pbr = (hop) => config(`route-map PBR permit 10
 match ip address STEER
 set ip next-hop ${hop}
access-list STEER extended permit ip any any`, `${dmz} policy-route route-map PBR
`);

test('C1: the policy-routing key holds the route map and its access list', () => {
  const key = (text) => readAsa(text).steersTraffic.key;
  assert.equal(key(pbr('10.0.2.2')), key(pbr('10.0.2.2')));
  assert.notEqual(key(pbr('10.0.2.2')), key(pbr('10.0.2.9')));
  assert.notEqual(key(pbr('10.0.2.2')), key(pbr('10.0.2.2').replace('permit ip any any', 'permit tcp any any')));
});

test('C2: the vpn-filter key holds the filter it names', () => {
  const key = (entry) => readAsa(config(`access-list F extended ${entry}
group-policy GP attributes
 vpn-filter value F`)).notUnderstood[0].key;
  assert.equal(key('permit ip any any'), key('permit ip any any'));
  assert.notEqual(key('permit ip any any'), key('deny ip any any'));
});

test('C3: words in a NAT description are not keywords', () => {
  const other = 'nat (inside,outside) after-auto source dynamic any interface';
  const names = (first) => readAsa(config(`object network S
 host 10.0.0.5
object network M
 host 192.0.2.9
${first}
${other}`)).snat.map((rule) => rule.name);
  assert.deepEqual(names('nat (inside,outside) source static S M description replaces the inactive one'), ['manual nat 1', 'manual nat 1 (reverse)', 'after-auto nat 2']);
  assert.deepEqual(names('nat (inside,outside) source static S M description not after-auto anymore'), ['manual nat 1', 'manual nat 1 (reverse)', 'after-auto nat 2']);
});

test('I1: VRF routes and VRF interfaces are reported, never dropped in silence', () => {
  const red = dmz.replace(' nameif dmz', ' vrf red\n nameif dmz');
  const text = config('route vrf red dmz 0.0.0.0 0.0.0.0 10.0.2.2', red);
  assert.deepEqual(readAsa(text, { context: 'red' }).notUnderstood.map((each) => [each.scope, each.text]), [['links', 'interface dmz: vrf …'], ['routes', 'route …']]);
  assert.equal(readAsa(config('route vrf red dmz 0.0.0.0 0.0.0.0 10.0.2.2', dmz)).notUnderstood[0].scope, 'routes');
});

test('I2: trailing words are not accepted', () => {
  const unread = (lines) => rulesOf(config(`object network H
 host 10.0.0.5
${lines}
access-group A in interface inside`))[0].unread.length;
  const ace = (rest) => unread(`access-list A extended permit ip any any ${rest}`);
  assert.equal(ace('log'), 0);
  assert.equal(ace('log warnings interval 30'), 0);
  assert.equal(ace('log disable'), 0);
  assert.equal(ace('log frobnicate'), 1);
  assert.equal(ace('log interval 30 wob'), 1);
  for (const member of ['network-object host 10.0.0.5 wob', 'network-object 10.0.0.0 255.0.0.0 wob', 'network-object object H wob', 'group-object INNER wob']) {
    assert.equal(unread(`object-group network INNER
 network-object host 10.0.0.6
object-group network G
 ${member}
access-list A extended permit ip object-group G any`), 1, member);
  }
  assert.equal(unread('object-group protocol P\n protocol-object tcp wob\naccess-list A extended permit object-group P any any'), 1);
  assert.equal(unread('object service S\n service tcp destination eq 80 destination eq 81\naccess-list A extended permit object S any any'), 1);
  assert.equal(unread('object network inactive\n host 10.0.0.7\naccess-list A extended permit ip any object inactive'), 0);
});

test('I3: an unknown block keeps the names at the end of its lines in the key', () => {
  const key = (host) => readAsa(config(`object network H
 host ${host}
frobnicate
 use H
 use more`)).notUnderstood[0].key;
  assert.notEqual(key('10.0.0.5'), key('10.0.0.6'));
});

test('I4, note 8 and proxy ARP are listed as not compared', () => {
  const firewall = readAsa(config(`same-security-traffic permit intra-interface
clock timezone JST 9
time-range T
 periodic daily 9:00 to 17:00
object network S
 host 10.0.0.5
 nat (inside,outside) static 192.0.2.9 no-proxy-arp`));
  assert.deepEqual(firewall.notCompared.map((each) => each.what).sort(), ['proxy ARP', 'the clock and time zone, which decide when schedules apply', 'traffic that leaves by the link it came in on (same-security-traffic permit intra-interface)']);
  assert.deepEqual(firewall.notCompared.find((each) => each.what.startsWith('the clock')).lines, [11]);
});

test('I5: a destination rule further down is still checked against the rules above it', () => {
  const firewall = readAsa(config(`object network SRV
 host 10.0.0.8
 nat (inside,outside) static 192.0.2.8
object network P
 host 192.0.2.50
object network S
 host 10.0.0.8
nat (outside,inside) after-auto source static any any destination static P S`));
  const check = firewall.stages.at(-1).rules.find((rule) => rule.name === 'reverse path object nat SRV (after untranslation)');
  assert.ok(check.match.dnat.includes('after-auto nat 1 (destination)'));
  assert.equal(check.action, 'drop');
  assert.equal(outcomeOf(firewall, 'outside', '203.0.113.9', '192.0.2.50', 80), 'drop');
});

test('I7: passing the reverse-path check after unidirectional twice NAT is a condition', () => {
  const firewall = readAsa(config(`object network P
 host 192.0.2.50
object network S
 host 10.0.0.8
nat (outside,inside) source static any any destination static P S unidirectional`));
  const rules = firewall.stages.slice(-2).toReversed().flatMap((stage) => stage.rules);
  assert.deepEqual(rules.map((rule) => [rule.action, rule.match.dnat, rule.match.conditions.flat().map((each) => [each.key, each.shared])]), [
    ['permit', ['manual nat 1 (destination)'], [['asa:unidirectional passes the reverse-path check', true]]],
    ['drop', ['manual nat 1 (destination)'], []],
    ['drop', 'none', [['asa:unidirectional rules take part in the reverse-path check of other sessions', true]]],
  ]);
});

test('note 7: a server session from a statically mapped port gets the mapped address', () => {
  const firewall = readAsa(config(`route outside 0.0.0.0 0.0.0.0 192.0.2.254
object network WEB
 host 10.0.0.8
 nat (inside,outside) static 192.0.2.3 service tcp https https
nat (inside,outside) after-auto source dynamic any interface`));
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.8', '203.0.113.9', 443, { sourcePort: 443 }), 'outside 203.0.113.9:443 from 192.0.2.3');
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.8', '203.0.113.9', 443), 'outside 203.0.113.9:443 from 192.0.2.1');
});

test('crypto selectors are compared with the address on the wire, before NAT', () => {
  const rules = rulesOf(config(`access-list CRYPTO extended permit ip 192.0.2.8 255.255.255.255 198.51.100.0 255.255.255.0
crypto map M 10 match address CRYPTO
crypto map M interface outside`));
  assert.equal(rules[0].match.destinationView, 'original');
});

test('R1: a shared key follows the interfaces named in (inside,outside)', () => {
  const key = (address) => readAsa(config(`object network L
 host 10.0.0.5
nat (inside,outside) source dynamic L MISSING interface`).replace('192.0.2.1 255', `${address} 255`)).notUnderstood[0].key;
  assert.equal(key('192.0.2.1'), key('192.0.2.1'));
  assert.notEqual(key('192.0.2.1'), key('192.0.2.2'));
});

packetTest('R2: an identity unidirectional rule counts in other sessions only under the condition', () => {
  const firewall = readAsa(config(`object network D
 host 10.0.2.5
 nat (dmz,inside) static 10.0.0.77
nat (dmz,inside) source static D D unidirectional`, dmz));
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '10.0.2.5', 80), 'drop');
  assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '10.0.2.5', 80, { holds: ['asa:unidirectional rules take part in the reverse-path check of other sessions'] }), 'dmz 10.0.2.5:80');
});

packetTest('R4: passing its own check does not skip the checks of later rules', () => {
  const firewall = readAsa(config(`object network T
 host 10.0.0.9
 nat (inside,outside) static 192.0.2.9
access-list A extended permit ip any any
access-group A in interface outside
nat (outside,inside) source static any any unidirectional`));
  const holds = ['asa:unidirectional passes the reverse-path check'];
  assert.equal(outcomeOf(firewall, 'outside', '203.0.113.9', '10.0.0.9', 80, { holds }), 'drop');
  assert.equal(outcomeOf(firewall, 'outside', '203.0.113.9', '10.0.0.8', 80, { holds }), 'inside 10.0.0.8:80');
  assert.equal(outcomeOf(firewall, 'outside', '203.0.113.9', '10.0.0.8', 80), 'drop');
});

test('the key of the learned routes follows protocols and policies, not descriptions', () => {
  const text = `router bgp 65000
 address-family ipv4 unicast
  neighbor 192.0.2.9 remote-as 65001
  neighbor 192.0.2.9 route-map IN in
  passive-interface inside
router ospf 1
 network 10.0.0.0 255.0.0.0 area 0
route-map IN permit 10
 match ip address prefix-list P
prefix-list P seq 5 permit 10.0.0.0/8
`;
  const learns = (body, interfaces = '') => readAsa(config(body, interfaces)).learnsRoutes;
  const base = learns(text);
  assert.match(base.key, /^asa:/);
  assert.ok(base.lines.length > 0);
  for (const [from, to] of [['192.0.2.9 remote-as', '192.0.2.8 remote-as'], ['area 0', 'area 1'], ['route-map IN in', 'route-map IN out'], ['permit 10.0.0.0/8', 'permit 10.0.0.0/9']]) {
    assert.notEqual(learns(text.replace(from, to)).key, base.key, to);
  }
  assert.equal(readAsa(config(text).replace(' nameif inside', ' description uplink to the lab\n nameif inside')).learnsRoutes.key, base.key);
  assert.equal(readAsa(config()).learnsRoutes.key, '');
  const dhcp = (distance) => readAsa(config('', `interface GigabitEthernet0/2
 nameif dmz
 dhcp client route distance ${distance}
 ip address dhcp setroute
`)).learnsRoutes.key;
  assert.notEqual(dhcp(1), dhcp(200));
});

test('the key of the learned routes holds the whole config but rules, NAT, objects and remarks', () => {
  const text = `router ospf 1
 network 10.0.0.0 255.0.0.0 area 0
access-list OUT extended permit ip any any
access-group OUT in interface outside
access-list TOBOX extended deny ospf any any
`;
  const key = (extra = '', interfaces = '') => readAsa(config(text + extra, interfaces)).learnsRoutes.key;
  const spare = (body) => `interface GigabitEthernet0/2\n nameif dmz\n security-level 50\n ip address 10.0.2.1 255.255.255.0\n${body}`;
  const base = key('', spare(''));
  for (const [extra, interfaces] of [['', ' shutdown\n'], ['', ' mtu 1400\n'], ['mtu dmz 1400\n', ''], ['route dmz 192.0.2.9 255.255.255.255 10.0.2.9\n', ''],
    ['access-group TOBOX in interface dmz control-plane\n', ''], ['crypto ikev2 enable dmz\n', '']]) {
    assert.notEqual(key(extra, spare(interfaces)), base, extra + interfaces);
  }
  assert.equal(key(`object network H
 host 10.0.2.9
object-group network G
 network-object host 10.0.2.9
access-list OUT extended deny ip object H object-group G
nat (inside,outside) source dynamic H interface
hostname other
username x password y
logging enable
`, spare(' description ospf area 9\n')), base);
});

test('two nat lines for one object: the later one is read and the other is reported', () => {
  const twice = `object network S
 host 10.0.0.5
 nat (inside,outside) static 192.0.2.8
 nat (inside,outside) static 192.0.2.9`;
  const blocks = twice.replace(' nat (inside,outside) static 192.0.2.9', 'object network S\n nat (inside,outside) static 192.0.2.9');
  for (const text of [twice, blocks]) {
    const firewall = readAsa(config(text));
    assert.deepEqual(firewall.snat.map((rule) => formatIp({ family: 4, value: rule.to.map[0].toLow })), ['192.0.2.9']);
    assert.deepEqual(firewall.notUnderstood.map((each) => [each.scope, each.text]), [['nat', 'object S: nat …']]);
  }
});

test('config text never ends in "bad model"', () => {
  const odd = [
    'interface GigabitEthernet0/3\n nameif inside\n security-level 100',
    'access-list A extended permit tcp any any range 80 70\naccess-group A in interface inside',
    'object network S\n host 10.0.0.5\n nat (inside,outside) static 192.0.2.8 service ip 1 2',
    'route outside 10.9.0.0 255.255.0.0 192.0.2.254 ' + '9'.repeat(400),
  ];
  for (const extra of odd) {
    const firewall = readAsa(config(extra));
    const reported = firewall.notUnderstood.length + firewall.stages[0].rules.filter((rule) => rule.unread.length).length;
    assert.ok(reported > 0, extra);
  }
  const lines = office.split('\n');
  lines.forEach((_, i) => {
    for (const changed of [lines.toSpliced(i, 1), lines.toSpliced(i, 0, lines[i])]) {
      try {
        readAsa(changed.join('\n'));
      } catch (error) {
        assert.ok(error instanceof ReaderError, `line ${i + 1}: ${error.message}`);
      }
    }
  });
});

test('an interface without IPv6 configured: whether it takes IPv6 packets is not settled', () => {
  const firewall = readAsa(config('', `${dmz} ipv6 enable
`));
  assert.deepEqual(firewall.links.map((link) => [link.name, link.carries]), [['outside', { 6: null }], ['inside', { 6: null }], ['dmz', undefined]]);
  assert.deepEqual(readAsa(office).links.map((link) => link.carries?.[6]), [undefined, undefined, null, null, null]);
});

test('conditions that are true for some traffic and not other traffic are marked real', () => {
  const rule = (time) => rulesOf(config(`time-range T
${time.map((each) => ` ${each}`).join('\n')}
object network SITE
 fqdn updates.example.com
access-list A extended permit tcp user LOCAL\\alex any object SITE eq 443 time-range T
access-group A in interface inside`))[0].match;
  const real = (time) => rule(time).conditions.flat().map((each) => each.real ?? false);
  assert.equal(rule(['periodic daily 9:00 to 17:00']).destination.conditions[0].real, true);
  assert.deepEqual(real(['periodic daily 9:00 to 17:00']), [true, true]);
  assert.deepEqual(real(['periodic monday 8:00 to friday 17:00']), [true, true]);
  assert.deepEqual(real(['absolute start 09:00 24 December 2026 end 09:00 25 December 2026']), [true, false]);
  assert.deepEqual(real(['absolute end 09:00 25 December 2026', 'periodic daily 9:00 to 17:00']), [true, false]);
  const vpn = rulesOf(config('crypto map M interface outside\naccess-list A extended deny ip any any\naccess-group A in interface outside'));
  assert.equal(vpn[0].match.conditions[0][0].real, undefined);
});

test('a route or NAT rule with an unknown option is kept and reported', () => {
  const route = readAsa(config('route outside 10.9.0.0 255.255.0.0 192.0.2.254 1 wobble'));
  assert.deepEqual(route.routes.map((each) => each.nextHop), ['192.0.2.254']);
  assert.deepEqual(route.notUnderstood.map((each) => each.scope), ['routes']);
  for (const text of [
    'nat (inside,outside) source static any any wobble',
    'nat (inside,outside) after-auto source dynamic any interface wobble 7',
    'object network S\n host 10.0.0.5\n nat (inside,outside) static 192.0.2.9 wobble',
  ]) {
    const firewall = readAsa(config(text));
    assert.equal(firewall.snat.filter((rule) => !rule.name.endsWith('(reverse)')).length, 1, text);
    assert.deepEqual(firewall.notUnderstood.map((each) => each.scope), ['nat'], text);
  }
});

test('an unknown line under an object keeps its NAT rules; access list entries that use it are unread', () => {
  const firewall = readAsa(config(`object network S
 wobble
 host 10.0.0.5
 nat (inside,outside) static 192.0.2.9
object network M
 host 192.0.2.8
 wobble
object service P
 service tcp destination eq 80
 wobble
nat (inside,outside) source static any any destination static M S service P P
access-list A extended permit ip object S any
access-group A in interface inside`));
  assert.deepEqual(firewall.snat.map((rule) => rule.name), ['manual nat 1', 'manual nat 1 (reverse)', 'object nat S']);
  assert.equal(firewall.stages[0].rules[0].unread.length, 1);
  assert.deepEqual(firewall.notUnderstood.map((each) => [each.scope, each.text]).sort(), [['nat', 'object M: a statement that is not known'], ['nat', 'object P: a statement that is not known'], ['nat', 'object S: a statement that is not known']]);
});

test('an unknown line under an object whose only NAT rule is inactive is not reported', () => {
  const firewall = readAsa(config(`object network S
 host 10.0.0.5
 wobble
 nat (inside,outside) static 192.0.2.9 inactive`));
  assert.deepEqual(firewall.notUnderstood, []);
});

const exemption = `object network LAN
 subnet 10.1.1.0 255.255.255.0
object network REMOTE
 subnet 10.9.0.0 255.255.0.0
access-list ALL extended permit ip any any
access-group ALL in interface inside
route outside 0.0.0.0 0.0.0.0 192.0.2.254
`;
const exempt = 'nat (inside,outside) after-auto source static LAN LAN destination static REMOTE REMOTE no-proxy-arp route-lookup';
const pat = 'nat (inside,outside) after-auto source dynamic LAN interface';

packetTest('C2: after-auto is first match in the order written, exemption or not', () => {
  const send = (...lines) => outcomeOf(readAsa(config(exemption + lines.join('\n'))), 'inside', '10.1.1.7', '10.9.0.7', 80);
  assert.equal(send(exempt, pat), 'outside 10.9.0.7:80');
  assert.equal(send(pat, exempt), 'outside 10.9.0.7:80 from 192.0.2.1');
  assert.equal(send(pat), 'outside 10.9.0.7:80 from 192.0.2.1');
});

packetTest('C3: two object rules translate source and destination of one session', () => {
  const firewall = readAsa(config(`object network LAN
 subnet 10.1.1.0 255.255.255.0
 nat (inside,dmz) static 10.7.0.0
object network SRVNET
 subnet 10.2.0.0 255.255.255.0
 nat (dmz,inside) static 10.8.0.0
access-list ALL extended permit ip any any
access-group ALL global
route dmz 10.8.0.0 255.255.255.0 10.0.2.254`, dmz));
  assert.equal(outcomeOf({ ...firewall, stages: firewall.stages.slice(0, 1) }, 'inside', '10.1.1.5', '10.8.0.9', 80), 'dmz 10.2.0.9:80 from 10.7.0.5');
});

// ---- The NAT rule set, as a second model written from the comment in asa.js, against the reader ----

/** Small deterministic random numbers, so a failure repeats. */
const randomizer = (seed) => () => { seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff; return Math.floor(seed / 65536); };
const PORTS_OF = { inside: '10.1.0.1', outside: '192.0.2.1', dmz: '10.2.0.1' };
const NETS = ['10.1.0.8', '10.2.0.8', '10.7.0.0', '10.8.0.0', '198.51.100.0', '203.0.113.0', '10.1.0.12', '10.2.0.12'];
const number = (text) => parseIp(text).value;
const dotted = (value) => formatIp({ family: 4, value });
const routeOf = (address) => {
  const text = dotted(address);
  if (/^10\.(1\.0|7\.\d+)\./.test(text)) return 'inside';
  return /^10\.(2\.0|8\.\d+)\./.test(text) ? 'dmz' : 'outside';
};
const inBlock = (block, address) => address >= number(block.base) && address < number(block.base) + BigInt(block.size);
const moved = (from, to, address) => address - number(from.base) + number(to.base);
const nameOf = (block) => `N-${block.base}-${block.size}`;

function randomRules(random) {
  const pick = (list) => list[random() % list.length];
  const block = (size = pick([4, 4, 8])) => ({ base: pick(size === 8 ? ['10.1.0.8', '10.2.0.8', '10.7.0.0', '10.8.0.0'] : NETS), size });
  const rule = (section, index) => {
    // Half the rules share one interface pair, so that two of them often claim one session.
    const real = random() % 2 ? 'inside' : pick(Object.keys(PORTS_OF));
    const mapped = random() % 2 && real !== 'dmz' ? 'dmz' : pick(Object.keys(PORTS_OF).filter((each) => each !== real));
    // Sources mostly lie behind the real interface, and destinations are few, so that rules meet each other.
    const behind = { inside: ['10.1.0.8', '10.1.0.12'], dmz: ['10.2.0.8', '10.2.0.12'], outside: ['198.51.100.0', '203.0.113.0'] };
    const from = random() % 4 ? { base: pick(behind[real]), size: 4 } : block();
    const far = () => (random() % 3 ? { base: pick(['198.51.100.0', '10.7.0.0']), size: 4 } : block());
    const type = random() % 3 ? 'static' : 'dynamic';
    const to = type === 'static' ? (random() % 3 ? block(from.size) : from) : null;
    const seen = section === 2 || random() % 2 ? null : far();
    const destination = seen && { mapped: seen, real: random() % 2 ? seen : block(seen.size) };
    const identity = to === from && (!destination || destination.real === destination.mapped);
    // `service tcp REAL MAPPED` on the source side.
    const service = type === 'static' && random() % 3 === 0 ? { real: pick([443, 1234]), mapped: pick([443, 8443]) } : null;
    return {
      section, index, real, mapped, type, from, to, destination, service,
      routeLookup: identity && random() % 2 === 0,
      unidirectional: section !== 2 && type === 'static' && random() % 6 === 0,
    };
  };
  const some = (section, most) => Array.from({ length: random() % (most + 1) }, (_, i) => rule(section, i));
  return [...some(1, 2), ...some(2, 3), ...some(3, 3)];
}

function natConfig(rules) {
  const blocks = new Map();
  const use = (block) => { blocks.set(nameOf(block), block); return nameOf(block); };
  const ports = new Set();
  const port = (number) => { ports.add(number); return `P${number}`; };
  const manual = rules.filter((rule) => rule.section !== 2).map((rule) => {
    const source = rule.type === 'static' ? `static ${use(rule.from)} ${use(rule.to)}` : `dynamic ${use(rule.from)} interface`;
    const destination = rule.destination ? ` destination static ${use(rule.destination.mapped)} ${use(rule.destination.real)}` : '';
    return `nat (${rule.real},${rule.mapped})${rule.section === 3 ? ' after-auto' : ''} source ${source}${destination}${rule.service ? ` service ${port(rule.service.real)} ${port(rule.service.mapped)}` : ''}${rule.unidirectional ? ' unidirectional' : ''}${rule.routeLookup ? ' route-lookup' : ''}`;
  });
  const object = rules.filter((rule) => rule.section === 2).map((rule) => {
    const target = rule.type === 'static' ? `static ${use(rule.to)}` : 'dynamic interface';
    return `object network O${rule.index}\n subnet ${rule.from.base} ${rule.from.size === 8 ? '255.255.255.248' : '255.255.255.252'}\n nat (${rule.real},${rule.mapped}) ${target}${rule.service ? ` service tcp ${rule.service.real} ${rule.service.mapped}` : ''}${rule.routeLookup ? ' route-lookup' : ''}`;
  });
  const definitions = [...blocks].map(([name, block]) => `object network ${name}\n subnet ${block.base} ${block.size === 8 ? '255.255.255.248' : '255.255.255.252'}`);
  const services = [...ports].map((number) => `object service P${number}\n service tcp source eq ${number}`);
  return config([...definitions, ...services, ...object, ...manual, 'route outside 0.0.0.0 0.0.0.0 192.0.2.254', 'route dmz 10.8.0.0 255.255.0.0 10.2.0.254',
    'route inside 10.7.0.0 255.255.0.0 10.1.0.254', 'access-list ALL extended permit ip any any', 'access-group ALL global'].join('\n'), dmz)
    .replace('10.0.0.1 255', '10.1.0.1 255').replace('10.0.2.1 255', '10.2.0.1 255');
}

/** The rule set as the comment states it. Returns the expected result in outcomeOf's words. */
function expected(rules, ingress, source, destination, sourcePort, port) {
  const sends = (rule) => !rule.service || sourcePort === rule.service.real;
  const receives = (rule) => !rule.service || port === rule.service.mapped;
  const back = (rule) => rule.service?.real ?? port;
  const translated = (rule) => (rule.type === 'dynamic' ? number(PORTS_OF[rule.mapped]) : moved(rule.from, rule.to, source));
  const manual = (section) => {
    for (const rule of rules.filter((each) => each.section === section)) {
      const far = rule.destination;
      if (ingress === rule.real && inBlock(rule.from, source) && sends(rule) && (!far || inBlock(far.mapped, destination))
        && ((far && !rule.routeLookup) || routeOf(destination) === rule.mapped)) {
        return { egress: rule.mapped, destination: far ? moved(far.mapped, far.real, destination) : destination, port, source: translated(rule), untranslated: Boolean(far) };
      }
      if (rule.type === 'static' && !rule.unidirectional && ingress === rule.mapped && inBlock(rule.to, destination) && receives(rule) && (!far || inBlock(far.real, source))
        && (!rule.routeLookup || routeOf(destination) === rule.real)) {
        return { egress: rule.real, destination: moved(rule.to, rule.from, destination), port: back(rule), source: far ? moved(far.real, far.mapped, source) : source, untranslated: true };
      }
    }
    return null;
  };
  const objects = () => {
    const size = (rule) => rule.from.size;
    const ordered = rules.filter((each) => each.section === 2).sort((a, b) => (a.type === 'dynamic') - (b.type === 'dynamic')
      || size(a) - size(b) || Number(number(a.from.base) - number(b.from.base)) || String(a.index).localeCompare(String(b.index)));
    const reversed = ordered.find((rule) => rule.type === 'static' && ingress === rule.mapped && inBlock(rule.to, destination) && receives(rule)
      && (!rule.routeLookup || routeOf(destination) === rule.real));
    const egress = reversed ? reversed.real : routeOf(destination);
    const out = ordered.find((rule) => ingress === rule.real && inBlock(rule.from, source) && sends(rule) && egress === rule.mapped);
    if (!reversed && !out) return null;
    return {
      egress, destination: reversed ? moved(reversed.to, reversed.from, destination) : destination,
      port: reversed ? back(reversed) : port, source: out ? translated(out) : source, untranslated: Boolean(reversed),
    };
  };
  const found = manual(1) ?? objects() ?? manual(3) ?? { egress: routeOf(destination), destination, port, source, untranslated: false };
  if (!found.untranslated && Object.values(PORTS_OF).includes(dotted(destination))) return 'self';
  if (found.egress === ingress) return 'same-link';
  return `${found.egress} ${dotted(found.destination)}:${found.port}${found.source === source ? '' : ` from ${dotted(found.source)}`}`;
}

packetTest('random NAT tables over all three sections agree with the stated rule set', () => {
  const random = randomizer(20261225);
  const pick = (list) => list[random() % list.length];
  for (let table = 0; table < 400; table++) {
    const rules = randomRules(random);
    const text = natConfig(rules);
    const firewall = readAsa(text);
    assert.deepEqual(firewall.notUnderstood, [], text);
    // Only translation is compared here; the reverse-path check is a stage of its own.
    const translationOnly = { ...firewall, stages: firewall.stages.slice(0, 1) };
    // Most packets are aimed at what the rules name, or they would seldom match two rules at once.
    const used = rules.flatMap((rule) => [rule.from, rule.to, rule.destination?.mapped, rule.destination?.real].filter(Boolean));
    const ends = rules.flatMap((rule) => [rule.real, rule.mapped]);
    for (let i = 0; i < 300; i++) {
      const ingress = ends.length && random() % 4 ? pick(ends) : pick(Object.keys(PORTS_OF));
      const address = (mostly) => {
        if (used.length && random() % 5) {
          const block = mostly.length && random() % 3 ? pick(mostly) : pick(used);
          return dotted(number(block.base) + BigInt(random() % block.size));
        }
        return random() % 3 ? dotted(number(pick(NETS)) + BigInt(random() % 4)) : pick(Object.values(PORTS_OF));
      };
      const source = address(rules.map((rule) => rule.from));
      const destination = address(rules.flatMap((rule) => [rule.destination?.mapped, rule.to].filter(Boolean)));
      const [sourcePort, port] = [pick([40000, 443, 1234]), pick([80, 443, 8443])];
      const want = expected(rules, ingress, number(source), number(destination), sourcePort, port);
      const got = outcomeOf(translationOnly, ingress, source, destination, port, { sourcePort });
      assert.equal(got, want, `table ${table}: ${ingress} ${source}:${sourcePort} -> ${destination}:${port}\n${text}`);
    }
  }
});

test('Minor 2: an inline mapped address in object NAT takes the size of the real subnet', () => {
  const nat = (mapped) => readAsa(config(`object network S
 subnet 10.4.0.0 255.255.255.0
 nat (inside,outside) static ${mapped}`));
  assert.deepEqual(nat('192.0.2.0').notUnderstood, []);
  assert.deepEqual(nat('192.0.2.0').snat[0].to.map.map((piece) => [formatIp({ family: 4, value: piece.toLow }), Number(piece.high - piece.low)]), [['192.0.2.0', 255]]);
  assert.equal(nat('192.0.2.7').notUnderstood.length, 1);
});

const MARKER = 'SeCrEtMaRkEr';

test('G: no value from the config is shown, only where it stands and the keyword', () => {
  const secrets = [
    `vpdn username branch@isp password ${MARKER} store-local`, `tacacs-server key ${MARKER}`, `isakmp key ${MARKER} address 192.0.2.9`,
    `wccp web-cache password ${MARKER}`, `auto-update server https://u:${MARKER}@example.com/a`, `username bob password ${MARKER} vpn-filter value F`,
    `route outside 10.9.0.0 255.255.0.0 192.0.2.254 1 ${MARKER}`, `sysopt wobble ${MARKER}`, `access-group G in interface inside ${MARKER}`,
    `nat (inside,outside) source static any any ${MARKER}`, `access-list A extended permit ip any any ${MARKER}\naccess-group A in interface inside`,
    `object network S\n host 10.0.0.5\n wobble ${MARKER}\n nat (inside,outside) static 192.0.2.9 ${MARKER}`,
    `group-policy GP attributes\n vpn-filter value ${MARKER}`, `frobnicate\n password ${MARKER}`,
  ];
  const inInterface = [`pppoe client secret ${MARKER}`, `vrrp 1 authentication text ${MARKER}`, `hello authentication key ${MARKER}`,
    `ip address ${MARKER} 255.0.0.0`, `ipv6 address ${MARKER}`];
  const texts = [...secrets.map((each) => config(each)), ...inInterface.map((each) => config('', `${dmz} ${each}\n`))];
  const lines = office.split('\n');
  lines.forEach((line, i) => texts.push(lines.toSpliced(i + 1, 0, `${/^\s/.test(line) ? ' ' : ''}x-invented-knob ${MARKER}`).join('\n')));
  const base = readAsa(office);
  texts.forEach((text, index) => {
    let shown;
    try {
      const firewall = readAsa(text);
      // Comparing is slow, so of the inserted lines only every tenth also goes through the report.
      const report = index < secrets.length + inInterface.length || index % 10 === 0 ? compareFirewalls(base, firewall) : null;
      shown = JSON.stringify(firewall, (key, value) => (key === 'key' ? undefined : typeof value === 'bigint' ? String(value) : value))
        + (report ? toText(report) + toMarkdown(report) + toJson(report) : '');
    } catch (error) {
      assert.ok(error instanceof ReaderError, error.message);
      shown = error.message;
    }
    assert.ok(!shown.includes(MARKER), `${text.split('\n').find((line) => line.includes(MARKER))}\n${shown.slice(Math.max(0, shown.indexOf(MARKER) - 100), shown.indexOf(MARKER) + 20)}`);
  });
});

test('G: what is shown names the place and the keyword', () => {
  const firewall = readAsa(config('vpdn group G request dialout pppoe\ntacacs-server key x', `${dmz} vrrp 1 ip 10.0.2.9\n`));
  assert.deepEqual(firewall.notUnderstood.map((each) => each.text), ['interface dmz: vrrp …', 'vpdn …', 'tacacs-server …']);
});

const trunk = (extra = '', sub = 10) => config(extra, `interface GigabitEthernet0/2
 no nameif
interface GigabitEthernet0/2.${sub}
 vlan ${sub}
 nameif dmz
 security-level 50
 ip address 10.0.2.1 255.255.255.0
`);

test('E: a link says which port and VLAN it hangs on', () => {
  const attach = (text, name = 'dmz') => readAsa(text).links.find((link) => link.name === name).attachment;
  assert.equal(attach(trunk()).vlan, 10);
  assert.equal(attach(trunk(), 'inside').vlan, null);
  assert.equal(attach(trunk()).key, attach(trunk()).key);
  assert.notEqual(attach(trunk()).key, attach(trunk('', 20)).key);
  assert.notEqual(attach(trunk()).key, attach(trunk().replace(' no nameif', ' no nameif\n shutdown')).key);
  assert.notEqual(attach(trunk()).key, attach(trunk().replace(' no nameif', ' no nameif\n channel-group 1 mode active')).key);
  assert.equal(attach(trunk()).key, attach(trunk().replace(' no nameif', ' no nameif\n description uplink')).key);
  const svi = (ports) => attach(config(ports, 'interface Vlan5\n nameif dmz\n security-level 50\n'));
  const port = 'interface Ethernet0/1\n switchport access vlan 5';
  assert.equal(svi(port).vlan, null);
  assert.notEqual(svi(port).key, svi('interface Ethernet0/2\n switchport access vlan 5').key);
  assert.notEqual(svi(port).key, svi(`${port}\n switchport protected`).key);
  assert.notEqual(svi(port).key, svi(`${port}\ninterface Ethernet0/3\n switchport trunk allowed vlan 4-6`).key);
  const bundle = (member) => attach(config(`interface ${member}\n channel-group 1 mode active`, 'interface Port-channel1\n nameif dmz\n'));
  assert.notEqual(bundle('GigabitEthernet0/3').key, bundle('GigabitEthernet0/4').key);
  const redundant = attach(config('', 'interface Redundant1\n member-interface GigabitEthernet0/3\n nameif dmz\n'));
  assert.ok(redundant.key.includes('GigabitEthernet0/3'));
  assert.deepEqual(readAsa(config('', 'interface Redundant1\n member-interface GigabitEthernet0/3\n nameif dmz\n')).notUnderstood, []);
});

test('E: a bridge group is not modeled, and its key holds all its members', () => {
  const group = (member) => readAsa(config(`interface ${member}\n bridge-group 1`, 'interface GigabitEthernet0/2\n nameif dmz\n bridge-group 1\n')).notUnderstood[0];
  assert.equal(group('GigabitEthernet0/3').text, 'interface dmz: bridge-group …');
  assert.notEqual(group('GigabitEthernet0/3').key, group('GigabitEthernet0/4').key);
});

test('F: how equal routes share traffic is one key with the vendor in front', () => {
  const key = (extra) => readAsa(config(extra)).tieKey;
  assert.ok(key('').startsWith('asa:'));
  assert.notEqual(key(''), key('zone Z ecmp'));
  assert.notEqual(key('router ospf 1\n maximum-paths 2'), key('router ospf 1\n maximum-paths 4'));
});

test('statements that can reach transit traffic are not passed over', () => {
  const scopes = (extra) => readAsa(config(extra)).notUnderstood.map((each) => each.scope);
  assert.deepEqual(scopes('crypto map M 10 set reverse-route'), ['routes']);
  assert.deepEqual(scopes('dynamic-access-policy-record DfltAccessPolicy'), []);
  assert.deepEqual(scopes('dynamic-access-policy-record P\n network-acl A'), ['policy']);
  const identity = (domain) => rulesOf(config(`user-identity default-domain ${domain}
access-list A extended permit ip user LOCAL\\alex any any
access-group A in interface inside`))[0].match.conditions[0][0].key;
  assert.notEqual(identity('ONE'), identity('TWO'));
});

test('shunning, IPS and multiple mode reach transit traffic; an FQDN needs DNS lookup', () => {
  const scopes = (extra) => readAsa(config(extra)).notUnderstood.map((each) => each.scope);
  for (const line of ['mode multiple', 'threat-detection scanning-threat shun duration 60', 'ip audit interface outside P', 'ip audit attack action alarm drop']) {
    assert.deepEqual(scopes(line), ['policy'], line);
  }
  for (const line of ['no firewall transparent', 'logging host inside 10.0.0.5',
    'threat-detection basic-threat', 'ip audit name P attack']) assert.deepEqual(scopes(line), [], line);
  const fqdn = (lookup) => rulesOf(config(`${lookup}dns server-group DefaultDNS
 name-server 10.0.0.53
object network F
 fqdn www.example.com
access-list A extended permit ip any object F
access-group A in interface inside`))[0].match.destination.conditions[0].key;
  assert.notEqual(fqdn('dns domain-lookup outside\n'), fqdn(''));
  assert.equal(fqdn('dns domain-lookup outside\n'), 'fqdn:www.example.com');
});

test('the distance or tracking of a learned route on an interface is not passed over', () => {
  for (const line of ['dhcp client route distance 10', 'dhcp client route track 1', 'pppoe client route distance 10', 'pppoe client route track 1']) {
    assert.deepEqual(readAsa(config('', `${dmz} ${line}\n`)).notUnderstood.map((each) => each.scope), ['routes'], line);
  }
});

test('a shut parent port, or a bundle with every member shut, takes the interfaces above it down', () => {
  const permit = 'access-list ALL extended permit ip any any\naccess-group ALL global';
  const verdict = (before, after) => compareFirewalls(readAsa(before), readAsa(after)).verdict;
  const up = trunk(permit);
  assert.equal(verdict(up, up.replace(' no nameif', ' no nameif\n shutdown')), 'different');
  const bundle = (first, second, sub = '') => config(`${permit}
interface GigabitEthernet0/3
 channel-group 1 mode active${first}
interface GigabitEthernet0/4
 channel-group 1 mode active${second}`, `interface Port-channel1${sub ? '\n no nameif\ninterface Port-channel1.10\n vlan 10' : ''}
 nameif dmz
 security-level 50
 ip address 10.0.2.1 255.255.255.0
`);
  const enabled = (text) => readAsa(text).links.find((link) => link.name === 'dmz').enabled;
  for (const sub of ['', '.10']) {
    assert.equal(verdict(bundle('', '', sub), bundle('\n shutdown', '\n shutdown', sub)), 'different');
    assert.equal(enabled(bundle('\n shutdown', '', sub)), true);
  }
  assert.equal(enabled(bundle('', '', '.10').replace('interface Port-channel1\n', 'interface Port-channel1\n shutdown\n')), false);
});

const WEB = `object network WEB
 host 10.0.2.10
object network WEBHOST
 host 10.0.2.10
object network REMOTE
 subnet 10.9.0.0 255.255.0.0
object service HIGH
 service tcp source eq 1234
access-list D extended permit ip any any
access-group D in interface dmz
route outside 0.0.0.0 0.0.0.0 192.0.2.254
`;
const exemptWeb = 'nat (dmz,outside) after-auto source static WEBHOST WEBHOST destination static REMOTE REMOTE no-proxy-arp route-lookup';
const hideWeb = 'nat (dmz,outside) after-auto source dynamic WEBHOST interface';

test('N1: a port forward settles only its own port for section 3', () => {
  const forward = (...lines) => readAsa(config(`${WEB}object network WEB
 nat (dmz,outside) static 192.0.2.3 service tcp 443 443
${lines.join('\n')}`, dmz));
  assert.equal(compareFirewalls(forward(exemptWeb, hideWeb), forward(hideWeb, exemptWeb)).verdict, 'different');
  assert.equal(compareFirewalls(forward(exemptWeb, hideWeb), forward(hideWeb)).verdict, 'different');
});

test('N1: a manual rule with service settles only its own port', () => {
  const nat = (...lines) => readAsa(config(`${WEB}nat (dmz,outside) after-auto source static WEBHOST WEBHOST service HIGH HIGH
${lines.join('\n')}`, dmz));
  const send = (firewall, sourcePort) => outcomeOf(firewall, 'dmz', '10.0.2.10', '10.9.0.7', 80, { sourcePort });
  assert.equal(send(nat(exemptWeb, hideWeb), 5555), 'outside 10.9.0.7:80');
  assert.equal(send(nat(hideWeb, exemptWeb), 5555), 'outside 10.9.0.7:80 from 192.0.2.1');
  assert.equal(compareFirewalls(nat(exemptWeb, hideWeb), nat(hideWeb, exemptWeb)).verdict, 'different');
});

test('N2: without a lookup interface FQDN rules stop working, and name servers are not compared', () => {
  const block = (dns) => readAsa(config(`${dns}object network BAD
 fqdn v4 evil.example.com
access-list A extended deny ip object BAD any
access-list A extended permit ip any any
access-group A in interface inside
route outside 0.0.0.0 0.0.0.0 192.0.2.254`));
  const on = 'dns domain-lookup outside\ndns server-group DefaultDNS\n name-server 192.0.2.53\n';
  assert.notEqual(compareFirewalls(block(on), block('')).verdict, 'same');
  assert.notEqual(compareFirewalls(block(on), block(on.replace('dns domain-lookup outside\n', ''))).verdict, 'same');
  assert.ok(block(on).notCompared.some((each) => each.what.includes('name servers')));
  assert.ok(!readAsa(config(on)).notCompared.some((each) => each.what.includes('name servers')));
});

const elsewhere = (objects, ...lines) => readAsa(config(`object network LAN
 subnet 10.0.0.0 255.255.255.0
object network SNAT
 subnet 10.8.0.0 255.255.255.0
object network REMOTE
 subnet 10.9.0.0 255.255.0.0
${objects}${lines.join('\n')}
access-list ALL extended permit ip any any
access-group ALL global
route outside 0.0.0.0 0.0.0.0 192.0.2.254`, dmz));
const lanPat = 'nat (inside,dmz) source dynamic LAN interface';

test('N3: one manual rule settles source and destination, or neither', () => {
  const twice = 'nat (inside,dmz) source static LAN SNAT destination static REMOTE REMOTE';
  // Only the session itself: the reverse-path check of other sessions does depend on the order.
  for (const firewall of [elsewhere('', lanPat, twice), elsewhere('', twice, lanPat)]) {
    assert.equal(outcomeOf(firewall, 'inside', '10.0.0.5', '10.9.0.7', 80), 'dmz 10.9.0.7:80 from 10.8.0.5');
  }
});

test('N3: a section 1 rule after an object rule translated the destination back is not settled', () => {
  const web = 'object network WEB\n host 10.0.2.10\n nat (dmz,inside) static 10.9.0.7\n';
  const firewall = elsewhere(web, lanPat);
  const translationOnly = { ...firewall, stages: firewall.stages.slice(0, 1) };
  const send = (holds) => outcomeOf(translationOnly, 'inside', '10.0.0.5', '10.9.0.7', 80, { holds });
  assert.equal(send([]), 'dmz 10.0.2.10:80');
  assert.equal(send(['asa:a section 1 NAT rule applies after an object rule translated the destination']), 'dmz 10.0.2.10:80 from 10.0.2.1');
  assert.equal(compareFirewalls(firewall, elsewhere(web, lanPat)).verdict, 'same');
});

test('G: a value wrapped onto a line of its own is not taken for a keyword', () => {
  const texts = [config(MARKER), config('', `${dmz} ${MARKER}\n`), config(`router ${MARKER}`), config(`no ${MARKER}`),
    config(`object network S\n host 10.0.0.5\n ${MARKER}\n nat (inside,outside) static 192.0.2.9`),
    config(`access-list A ${MARKER}\naccess-group A in interface inside`), config(`group-policy GP attributes\n vpn-filter value F\n${MARKER}\n vpn-filter value F`)];
  for (const text of texts) {
    const firewall = readAsa(text);
    const shown = JSON.stringify(firewall, (key, value) => (key === 'key' || key === 'tieKey' ? undefined : typeof value === 'bigint' ? String(value) : value));
    assert.ok(!shown.includes(MARKER), shown.slice(Math.max(0, shown.indexOf(MARKER) - 100), shown.indexOf(MARKER) + 20));
  }
  assert.deepEqual(readAsa(config(MARKER, `${dmz} ${MARKER}\n`)).notUnderstood.map((each) => each.text),
    ['interface dmz: a statement that is not known', 'a statement that is not known']);
});
