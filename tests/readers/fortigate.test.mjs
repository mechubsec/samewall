import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ReaderError, checkModel } from '../../src/model.js';
import { formatRange, parseIp } from '../../src/ip.js';
import { pairLinks } from '../../src/links.js';
import { outcomeOf } from '../../src/oracle.js';
import { compareFirewalls } from '../../src/compare.js';
import { toJson, toMarkdown, toText } from '../../src/report.js';
import { readFortigate } from '../../src/readers/fortigate.js';

const read = (text, options) => checkModel(readFortigate(text, options));
const sample = fs.readFileSync(new URL('../samples/office.fortigate.conf', import.meta.url), 'utf8');

const addr = (value) => value.ranges.map(formatRange);
const svc = (services) => services.terms.map((term) => {
  if (term.icmp) return `icmp ${term.icmp.type}`;
  if (!term.destinationPorts) return String(term.protocol);
  const [low, high] = term.destinationPorts;
  return `${term.protocol}/${low === high ? low : `${low}-${high}`}${term.sourcePorts ? ` from ${term.sourcePorts.join('-')}` : ''}`;
});
const ruleOf = (firewall, name) => firewall.stages[0].rules.find((rule) => rule.name === name);
const ruleNames = (firewall) => firewall.stages[0].rules.map((rule) => rule.name);

/** A small config: two links, one of everything a test needs, and the given extra text. */
const config = ({ policy = '', more = '', header = '#config-version=FGT60F-7.4.4-FW-build1:opmode=0:vdom=0', settings = '' } = {}) => `${header}
config system settings
${settings}
end
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.248
    next
    edit "port1"
        set ip 10.0.1.1 255.255.255.0
    next
    edit "port2"
        set ip 10.0.2.1 255.255.255.0
    next
end
${more}
config firewall policy
${policy}
end
`;

const policy = (body, id = 1) => `edit ${id}
    set name "p${id}"
${body}
next`;
const base = `set srcintf "port1"
    set dstintf "wan1"
    set srcaddr "all"
    set dstaddr "all"
    set action accept
    set schedule "always"
    set service "ALL"`;
const small = (extra = '', options = {}) => read(config({ ...options, policy: policy(`${base}\n${extra}`) }));
const object = (path, name, body) => `config ${path}\nedit "${name}"\n${body}\nnext\nend`;

const VIP = object('firewall vip', 'v1', 'set extip 203.0.113.3\nset mappedip "10.0.2.10"\nset extintf "wan1"');
const toVip = 'set srcintf "wan1"\nset dstintf "port2"\nset srcaddr "all"\nset dstaddr "v1"\nset action accept\nset schedule "always"\nset service "ALL"';
const deny = 'set srcintf "wan1"\nset dstintf "port2"\nset srcaddr "all"\nset dstaddr "all"\nset schedule "always"\nset service "ALL"';

// ---- the sample office ----

test('the office reads completely', () => {
  const firewall = read(sample);
  assert.deepEqual(firewall.notUnderstood, []);
  assert.deepEqual(firewall.stages[0].rules.flatMap((rule) => rule.unread), []);
  assert.deepEqual(firewall.dnat.flatMap((rule) => rule.unread), []);
  assert.equal(firewall.name, 'office-fgt');
  assert.deepEqual(firewall.learnsRoutes, { yes: false, why: '', key: '', lines: [], byLease: false });
  assert.equal(firewall.steersTraffic.yes, false);
});

test('office links and routes', () => {
  const firewall = read(sample);
  const text = (prefix) => `${formatRange({ family: prefix.family, low: prefix.value, high: prefix.value })}/${prefix.length}`;
  assert.deepEqual(firewall.links.map((link) => [link.name, link.zone, link.kind, link.addresses.map(text), link.enabled]), [
    ['wan1', 'untrust', 'port', ['203.0.113.2/29', '2001:db8:ffff::2/64'], true],
    ['internal1', 'trust', 'port', ['10.1.10.1/24', '2001:db8:1:10::1/64'], true],
    ['internal2', 'dmz', 'port', ['10.1.20.1/24'], true],
    ['internal3', 'guest', 'port', ['10.1.30.1/24'], true],
    ['hq-vpn', 'vpn', 'tunnel', [], true],
  ]);
  assert.deepEqual(firewall.routes.map((route) => [text(route.prefix), route.out, route.nextHop]), [
    ['0.0.0.0/0', 'wan1', '203.0.113.1'], ['10.9.0.0/16', 'hq-vpn', null], ['::/0', 'wan1', '2001:db8:ffff::1'],
  ]);
});

test('office rules in order, with ranges, services and actions', () => {
  const rows = read(sample).stages[0].rules.map((rule) => [rule.name, rule.action, rule.in.join(), rule.out.join(),
    addr(rule.match.source).join(), addr(rule.match.destination).join(), svc(rule.match.services).join(), String(rule.match.dnat), rule.snat?.kind ?? '']);
  const all4 = '0.0.0.0/0';
  const web = '6/443';
  assert.deepEqual(rows, [
    ['block-kiosk', 'drop', 'internal1', 'wan1,internal2,internal3,hq-vpn', '10.1.10.200', all4, 'any', 'either', ''],
    ['users-web', 'permit', 'internal1', 'wan1', '10.1.10.0/24', all4, '6/80,6/443,17/443', 'none', 'egress-address'],
    ['users-dns-ntp', 'permit', 'internal1', 'wan1', '10.1.10.0/24', all4, '6/53,17/53,17/123', 'none', 'egress-address'],
    ['users-ping', 'permit', 'internal1', 'wan1', '10.1.10.0/24', all4, 'icmp 8', 'none', 'egress-address'],
    ['users-app', 'permit', 'internal1', 'internal2', '10.1.10.0/24', '10.1.20.10', '6/22,6/443', 'none', 'none'],
    ['users-files', 'permit', 'internal1', 'internal2', '10.1.10.0/24', '10.1.20.20', '6/445', 'none', 'none'],
    ['users-hq', 'permit', 'internal1', 'hq-vpn', '10.1.10.0/24', '10.9.0.0/16', 'any', 'none', 'none'],
    ['users-v6-web', 'permit', 'internal1', 'wan1', '2001:db8:1:10::/64', '::/0', web, 'none', 'none'],
    ['servers-updates (source VIP vip-files)', 'permit', 'internal2', 'wan1', '10.1.20.20', '198.51.100.0/24', web, 'none', 'mapped'],
    ['servers-updates', 'permit', 'internal2', 'wan1', '10.1.20.16/28', '198.51.100.0/24', web, 'none', 'egress-address'],
    ['guest-web', 'permit', 'internal3', 'wan1', '10.1.30.0/24', all4, '6/80,6/443,6/53,17/53', 'none', 'egress-address'],
    ['web-in', 'permit', 'wan1', 'internal2', all4, all4, web, 'vip-web', 'none'],
    ['admin-in', 'permit', 'wan1', 'internal2', '198.51.100.128/26', all4, '6/22', 'vip-admin', 'none'],
    ['partner-ssh', 'permit', 'wan1', 'internal2', '198.51.100.128/26', all4, '6/22', 'vip-files', 'none'],
    ['hq-app', 'permit', 'hq-vpn', 'internal2', '10.9.0.0/16', '10.1.20.10', web, 'none', 'none'],
    ['hq-rdp', 'permit', 'hq-vpn', 'internal1', '10.9.5.0/24', '10.1.10.50-10.1.10.80', '6/3389', 'none', 'none'],
  ]);
});

test('office NAT', () => {
  const firewall = read(sample);
  const show = (rule) => [rule.name, rule.in.join(), addr(rule.match.destination)[0], svc(rule.match.services)[0],
    formatRange({ family: 4, low: rule.map[0].toLow, high: rule.map[0].toLow }), rule.ports.map((piece) => `${piece.low}>${piece.toLow}`).join()];
  assert.deepEqual(firewall.dnat.map(show), [
    ['vip-web', 'wan1', '203.0.113.3', '6/443', '10.1.20.10', '443>443'],
    ['vip-admin', 'wan1', '203.0.113.3', '6/8443', '10.1.20.10', '8443>22'],
    ['vip-files', 'wan1', '203.0.113.4', 'any', '10.1.20.20', ''],
  ]);
  const [piece] = ruleOf(firewall, 'servers-updates (source VIP vip-files)').snat.map;
  assert.deepEqual([piece.low, piece.toLow].map((value) => formatRange({ family: 4, low: value, high: value })), ['10.1.20.20', '203.0.113.4']);
  assert.deepEqual(firewall.snat, []);
});

// Packets from outside to the private address are not translated, and only translated traffic matches a VIP policy.
test('office: no rule from outside accepts untranslated packets', () => {
  const fromOutside = read(sample).stages[0].rules.filter((rule) => rule.in.includes('wan1') && rule.action === 'permit');
  assert.ok(fromOutside.every((rule) => Array.isArray(rule.match.dnat) && rule.match.dnat.length === 1));
});

// ---- the vendor table ----

test('rules keep file order, disabled policies are skipped, a missing action denies', () => {
  const firewall = read(config({ policy: [
    policy('set srcintf "port1"\nset dstintf "wan1"\nset srcaddr "all"\nset dstaddr "all"\nset schedule "always"\nset service "ALL"', 9),
    policy(`${base}\nset status disable`, 2), policy(base, 1),
  ].join('\n') }));
  assert.deepEqual(firewall.stages[0].rules.map((rule) => [rule.name, rule.action]), [['p9', 'drop'], ['p1', 'permit']]);
  assert.deepEqual(firewall.stages[0].otherwise, [{ in: 'any', out: 'any', action: 'drop' }]);
});

test('zones expand to their members, and intrazone allow permits traffic no policy decides', () => {
  const more = 'config system zone\nedit "lan"\nset interface "port1" "port2"\nset intrazone allow\nnext\nedit "empty"\nnext\nend';
  const firewall = read(config({ more, policy: policy(base.replace('"port1"', '"lan"')) }));
  assert.deepEqual(ruleOf(firewall, 'p1').in, ['port1', 'port2']);
  assert.deepEqual(firewall.stages[0].otherwise[0], { in: ['port1', 'port2'], out: ['port1', 'port2'], action: 'permit' });
  const closed = read(config({ more: more.replace('set intrazone allow\n', ''), policy: policy(base.replace('"port1"', '"empty"')) }));
  assert.equal(closed.stages[0].otherwise.length, 1);
  assert.deepEqual(ruleOf(closed, 'p1').in, []);
});

test('a VIP translates only when a policy uses it, and deny rules follow match-vip', () => {
  assert.deepEqual(read(config({ more: VIP, policy: policy(deny) })).dnat, []);
  const dnatOfDeny = (options, extra = '') => {
    const firewall = read(config({ ...options, more: VIP, policy: `${policy(deny + extra)}\n${policy(toVip, 2)}` }));
    return firewall.stages[0].rules.filter((rule) => rule.action === 'drop').map((rule) => rule.match.dnat);
  };
  const release = (number) => ({ header: `#config-version=FGT60F-${number}-FW-build1:vdom=0` });
  assert.deepEqual(dnatOfDeny(release('7.4.4')), ['either']);
  assert.deepEqual(dnatOfDeny(release('7.2.4')), ['either']);
  assert.deepEqual(dnatOfDeny(release('7.2.3')), ['none']);
  assert.deepEqual(dnatOfDeny(release('7.0.15')), ['none']);
  assert.deepEqual(dnatOfDeny(release('7.4.4'), '\nset match-vip disable'), ['none']);
  assert.deepEqual(dnatOfDeny(release('7.0.15'), '\nset match-vip enable'), ['either']);
  assert.deepEqual(dnatOfDeny(release('7.4.4'), '\nset match-vip-only enable'), [['v1']]);
});

test('match-vip in a release the table does not cover is a condition', () => {
  const conditions = (header) => {
    const firewall = read(config({ header, more: VIP, policy: `${policy(deny)}\n${policy(toVip, 2)}` }));
    assert.deepEqual(ruleNames(firewall), ['p1', 'p1 (VIP traffic)', 'p2']);
    assert.deepEqual(ruleOf(firewall, 'p1 (VIP traffic)').match.dnat, ['v1']);
    return ruleOf(firewall, 'p1 (VIP traffic)').match.conditions[0][0];
  };
  const future = conditions('#config-version=FGT60F-8.0.0-FW-build1:vdom=0');
  assert.deepEqual([future.key, future.shared], ['fortigate:match-vip-default:8.0.0', true]);
  assert.equal(conditions('').shared, false);
});

test('a VIP and a plain address in one policy become two rules', () => {
  const firewall = read(config({ more: VIP, policy: policy(toVip.replace('"v1"', '"v1" "all"')) }));
  assert.deepEqual(firewall.stages[0].rules.map((rule) => [rule.name, rule.match.dnat]), [['p1', 'none'], ['p1 (VIP)', ['v1']]]);
});

test('central NAT: all VIPs translate, policies see the real address, the SNAT map translates', () => {
  const more = `${VIP}
config firewall ippool
edit "pool"
set startip 203.0.113.5
set endip 203.0.113.6
next
end
config firewall central-snat-map
edit 1
set srcintf "port1"
set dstintf "wan1"
set orig-addr "all"
set dst-addr "all"
set nat-ippool "pool"
next
edit 2
set srcintf "port2"
set dstintf "wan1"
set orig-addr "all"
set dst-addr "all"
set nat disable
next
end`;
  const firewall = read(config({ more, settings: 'set central-nat enable', policy: policy(`${base}\nset nat enable`) }));
  assert.deepEqual(firewall.dnat.map((rule) => rule.name), ['v1']);
  assert.equal(ruleOf(firewall, 'p1').match.dnat, 'either');
  assert.equal(ruleOf(firewall, 'p1').snat, null);
  assert.deepEqual(firewall.snat.map((rule) => [rule.name, rule.to.kind, addr(rule.to).join(), rule.unread.length]), [
    ['VIP v1', 'mapped', '', 1], ['central-snat 1', 'pool', '203.0.113.5-203.0.113.6', 0], ['central-snat 2', 'none', '', 0],
  ]);
  assert.deepEqual(firewall.notUnderstood.map((each) => each.scope), ['nat']);
});

test('IP pools replace the interface address, and a one-to-one VIP beats it but not a pool', () => {
  const pool = object('firewall ippool', 'pool', 'set startip 203.0.113.5\nset endip 203.0.113.5');
  const firewall = read(config({ more: `${VIP}\n${pool}`, policy: `${policy('set srcintf "port2"\nset dstintf "wan1"\nset srcaddr "all"\nset dstaddr "all"\nset action accept\nset schedule "always"\nset service "ALL"\nset nat enable\nset ippool enable\nset poolname "pool"')}\n${policy(toVip, 2)}` }));
  assert.deepEqual(ruleNames(firewall), ['p1', 'p2']);
  assert.deepEqual([ruleOf(firewall, 'p1').snat.kind, addr(ruleOf(firewall, 'p1').snat)], ['pool', ['203.0.113.5']]);
});

test('negation, excluded members, and IPv4 "all" apart from IPv6', () => {
  const more = `config firewall address
edit "lan"
set subnet 10.0.0.0 255.0.0.0
next
edit "hole"
set subnet 10.0.0.0 255.128.0.0
next
end
config firewall addrgrp
edit "rest"
set member "lan"
set exclude enable
set exclude-member "hole"
next
end`;
  const firewall = read(config({ more, policy: policy(base.replace('set srcaddr "all"', 'set srcaddr "rest"\nset srcaddr-negate enable')) }));
  const { match } = ruleOf(firewall, 'p1');
  assert.deepEqual([addr(match.source), match.source.negated, match.families], [['10.128.0.0/9'], true, [4]]);
  assert.deepEqual(addr(match.destination), ['0.0.0.0/0']);
  const both = small('set srcaddr6 "all"\nset dstaddr6 "all"\nset service-negate enable');
  assert.deepEqual([ruleOf(both, 'p1').match.families, addr(ruleOf(both, 'p1').match.source)], [[4, 6], ['0.0.0.0/0', '::/0']]);
  assert.equal(ruleOf(both, 'p1').match.services.negated, true);
});

test('services: source ports, ICMP, protocol numbers, groups, predefined and unlisted names', () => {
  const more = `config firewall service custom
edit "odd"
set tcp-portrange 80-90:1024-65535 443
set udp-portrange 53
next
edit "esp"
set protocol IP
set protocol-number 50
next
edit "HTTP"
set tcp-portrange 8080
next
end
config firewall service group
edit "grp"
set member "odd" "esp" "HTTP" "PING"
next
end`;
  const firewall = read(config({ more, policy: policy(base.replace('"ALL"', '"grp" "NTP"')) }));
  const { services } = ruleOf(firewall, 'p1').match;
  assert.deepEqual(svc(services), ['6/80-90 from 1024-65535', '6/443', '17/53', '50', '6/8080', 'icmp 8']);
  assert.deepEqual(services.conditions.map((each) => [each.key, each.shared]), [['fortigate:service:NTP', true]]);
  assert.deepEqual(ruleOf(firewall, 'p1').unread, []);
});

test('internet service replaces the destination and the service with a condition', () => {
  const firewall = read(config({ policy: policy('set srcintf "port1"\nset dstintf "wan1"\nset srcaddr "all"\nset internet-service enable\nset internet-service-name "Google-DNS"\nset action accept\nset schedule "always"') }));
  const [rule] = firewall.stages[0].rules;
  assert.deepEqual([rule.unread, rule.match.families, svc(rule.match.services)], [[], [4], ['any']]);
  assert.deepEqual(rule.match.conditions.map((list) => list.map((each) => each.key)), [['fortigate:internet-service-name:Google-DNS']]);
});

test('FQDN, geography, groups and schedules become conditions', () => {
  const more = `config firewall address
edit "u"
set type fqdn
set fqdn "Updates.Example.com"
next
edit "us"
set type geography
set country "US"
next
end
config firewall schedule recurring
edit "work"
set day monday friday
set start 09:00
set end 17:00
next
edit "nights"
set day sunday monday tuesday wednesday thursday friday saturday
set start 18:00
set end 00:00
next
edit "everyday"
set day sunday monday tuesday wednesday thursday friday saturday
next
end
config firewall schedule onetime
edit "xmas"
set start 09:00 2026/12/24
set end 09:00 2026/12/25
next
end`;
  const withSchedule = (name) => read(config({ more, policy: policy(base.replace('"always"', `"${name}"`)) })).stages[0].rules[0].match.conditions.flat()
    .map((each) => [each.key, each.shared, each.assumption]);
  assert.deepEqual(withSchedule('work'), [['schedule:weekly friday=09:00-17:00;monday=09:00-17:00', true, true]]);
  assert.deepEqual(withSchedule('nights'), [['schedule:daily=18:00-24:00', true, true]]);
  assert.deepEqual(withSchedule('xmas'), [['schedule:once=2026/12/24@09:00-2026/12/25@09:00', true, true]]);
  assert.deepEqual(withSchedule('everyday'), []);
  const firewall = read(config({ more, policy: policy(`${base.replace('set dstaddr "all"', 'set dstaddr "u" "us"')}\nset groups "staff"`) }));
  const { match } = firewall.stages[0].rules[0];
  assert.deepEqual(match.destination.conditions.map((each) => [each.key, each.assumption]), [['fqdn:updates.example.com', true], ['fortigate:geography:US', false]]);
  assert.match(match.conditions[0][0].key, /^fortigate:groups:staff:/);
});

test('learned routes, steering, blackholes and distance', () => {
  const dhcp = read(config().replace('set ip 203.0.113.2 255.255.255.248', 'set mode dhcp'));
  assert.equal(dhcp.learnsRoutes.yes, true);
  assert.equal(dhcp.links[0].dynamicAddress, true);
  assert.equal(read(config({ more: 'config router bgp\nset as 65000\nend' })).learnsRoutes.yes, true);
  const more = `config router static
edit 1
set dst 10.9.0.0 255.255.0.0
set blackhole enable
set distance 254
next
end
config router policy
edit 1
set input-device "port1"
set output-device "wan1"
next
end`;
  const firewall = read(config({ more }));
  assert.deepEqual(firewall.routes.map((route) => [route.out, route.preference]), [['drop', 254 * 65536 + 1]]);
  assert.equal(firewall.steersTraffic.yes, true);
  assert.match(firewall.steersTraffic.key, /set output-device "wan1"/);
  const sdwan = 'config system sdwan\nset status enable\nconfig members\nedit 1\nset interface "wan1"\nnext\nend\nend';
  const steered = read(config({ more: sdwan, policy: policy(base.replace('set dstintf "wan1"', 'set dstintf "virtual-wan-link"')) }));
  assert.deepEqual([steered.steersTraffic.yes, steered.stages[0].rules[0].out], [true, ['wan1']]);
});

test('VDOMs: the user picks one', () => {
  const text = `config vdom
edit root
next
edit other
next
end
config global
config system interface
edit "a"
set vdom "root"
next
edit "b"
set vdom "other"
next
end
end
config vdom
edit root
config firewall policy
end
end
config vdom
edit other
config firewall policy
end
end
`;
  assert.throws(() => readFortigate(text), (error) => error instanceof ReaderError && error.contexts.join() === 'root,other');
  assert.deepEqual(read(text, { context: 'other' }).links.map((link) => link.name), ['b']);
  assert.throws(() => readFortigate(text, { context: 'nope' }), ReaderError);
});

test('modes this reader does not compare are refused', () => {
  assert.throws(() => small('', { settings: 'set ngfw-mode policy-based' }), /policy-based/);
  assert.throws(() => small('', { settings: 'set opmode transparent' }), /transparent/);
});

// ---- review focus ----

test('BOM, Windows line endings and a CLI prompt read the same', () => {
  const pasted = `\uFEFFoffice-fgt # show full-configuration\r\n${sample.replace(/\n/g, '\r\n')}\r\noffice-fgt # \r\n`;
  assert.deepEqual(read(pasted).stages[0].rules.map((rule) => rule.match), read(sample).stages[0].rules.map((rule) => rule.match));
});

test('the wrong or a cut-off paste is an error, never an empty firewall', () => {
  for (const text of ['', 'Dec 24 10:00:00 host sshd[1]: Accepted publickey', '<html><body>config</body></html>',
    sample.slice(0, sample.indexOf('set name "users-app"')), sample.slice(0, sample.length / 2),
    'config system global\nset hostname "a"\nend\n', 'config system interface\nedit "a"\nset alias "never closed\nnext\nend\n']) {
    assert.throws(() => readFortigate(text), ReaderError, text.slice(0, 40));
  }
});

test('undefined names are unread, never "matches nothing"', () => {
  for (const [from, to] of [['set srcaddr "all"', 'set srcaddr "ghost"'], ['set dstaddr "all"', 'set dstaddr "ghost"'],
    ['"ALL"', '"ghost"'], ['"always"', '"ghost"'], ['set srcintf "port1"', 'set srcintf "ghost"']]) {
    const rule = read(config({ policy: policy(base.replace(from, to)) })).stages[0].rules[0];
    assert.equal(rule.unread.length > 0, true, to);
  }
});

test('names like __proto__, constructor and markup are plain text', () => {
  const more = `${object('firewall address', '__proto__', 'set subnet 10.0.1.5 255.255.255.255')}\n${object('firewall address', 'x', 'set type constructor')}`;
  const firewall = read(config({ more, policy: policy(base.replace('set srcaddr "all"', 'set srcaddr "__proto__"')).replace('"p1"', '"<b>**p**</b>"') }));
  assert.deepEqual([firewall.stages[0].rules[0].name, addr(firewall.stages[0].rules[0].match.source)], ['<b>**p**</b>', ['10.0.1.5']]);
  for (const bad of ['constructor', 'x']) assert.equal(small(`set srcaddr "${bad}"`, { more }).stages[0].rules[0].unread.length > 0, true, bad);
});

// ---- unknown statements ----

test('an unknown or widening statement in a policy makes the rule unread', () => {
  for (const line of ['set frobnicate enable', 'set tos 0x10', 'set ztna-status enable', 'set internet-service6 enable',
    'set nat46 enable', 'set reputation-minimum 3', 'config foo\nedit 1\nnext\nend',
    'set permit-any-host enable', 'set permit-stun-host enable']) {
    const rule = small(line).stages[0].rules[0];
    assert.equal(rule.unread.length, 1, line);
    assert.equal(rule.unread[0].shared, true);
  }
  assert.deepEqual(small('set ztna-status disable\nset logtraffic all\nset av-profile "default"').stages[0].rules[0].unread, []);
  assert.equal(small('set action ipsec').stages[0].rules[0].unread.length > 0, true);
});

test('unread keys are equal only when the rule and everything it names are', () => {
  const key = (mask, extra = '') => {
    const more = `${object('firewall address', 'a', `set subnet 10.0.1.0 ${mask}`)}\n${object('firewall addrgrp', 'g', 'set member "a"')}`;
    return read(config({ more, policy: policy(`${base.replace('set srcaddr "all"', 'set srcaddr "g"')}\nset frobnicate enable${extra}`) })).stages[0].rules[0].unread[0].key;
  };
  assert.equal(key('255.255.255.0'), key('255.255.255.0'));
  assert.notEqual(key('255.255.255.0'), key('255.255.0.0'));
  assert.notEqual(key('255.255.255.0'), key('255.255.255.0', '\nset comments "x"'));
});

test('an unknown statement in an object marks the rules that use it', () => {
  for (const [more, from, to] of [
    [object('firewall address', 'a', 'set subnet 10.0.1.0 255.255.255.0\nset frobnicate 1'), 'set srcaddr "all"', 'set srcaddr "a"'],
    [object('firewall service custom', 's', 'set tcp-portrange 80\nset iprange 10.0.0.1'), '"ALL"', '"s"'],
    [object('system zone', 'z', 'set interface "port1"\nset frobnicate 1'), 'set srcintf "port1"', 'set srcintf "z"'],
    [object('firewall schedule recurring', 'r', 'set day monday\nset frobnicate 1'), '"always"', '"r"'],
  ]) {
    assert.equal(read(config({ more, policy: policy(base.replace(from, to)) })).stages[0].rules[0].unread.length, 1, more);
  }
});

test('an unknown statement in a VIP or pool is unread and listed under nat', () => {
  const vip = read(config({ more: VIP.replace('set extintf', 'set frobnicate 1\nset extintf'), policy: policy(toVip) }));
  assert.equal(vip.dnat[0].unread.length, 1);
  assert.deepEqual(vip.notUnderstood.map((each) => each.scope), ['nat']);
  const pool = object('firewall ippool', 'pool', 'set startip 203.0.113.5\nset endip 203.0.113.5\nset frobnicate 1');
  const natted = small('set nat enable\nset ippool enable\nset poolname "pool"', { more: pool });
  assert.equal(natted.stages[0].rules[0].unread.length, 1);
  assert.deepEqual(natted.notUnderstood.map((each) => each.scope), ['nat']);
});

test('unknown statements outside rules are not understood, with their scope', () => {
  const scopes = (text) => read(text).notUnderstood.map((each) => each.scope);
  assert.deepEqual(scopes(config().replace('edit "port1"', 'edit "port1"\nset frobnicate 1')), ['links']);
  assert.deepEqual(scopes(config({ more: 'config router static\nedit 1\nset device "wan1"\nset frobnicate 1\nnext\nend' })), ['routes']);
  assert.deepEqual(scopes(config({ settings: 'set frobnicate enable' })), ['policy']);
  assert.deepEqual(scopes(config({ more: object('firewall policy6', '1', 'set action accept') })), ['policy']);
  assert.deepEqual(scopes(config({ more: object('firewall frobnicate', '1', 'set a b') })), ['policy']);
  assert.deepEqual(scopes(config({ more: object('router frobnicate', '1', 'set a b') })), ['routes']);
});


// ---- review round 1 ----

// Every parameter of the 7.4.4 CLI reference at its stated default, as "show full-configuration" writes them.
const FULL = {
  policy: `set anti-replay enable
set application-list ''
set auth-cert ''
set auth-path disable
set auth-redirect-addr ''
set auto-asic-offload enable
set av-profile ''
set block-notification disable
set captive-portal-exempt disable
set capture-packet disable
set casb-profile ''
set cifs-profile ''
set comments ''
set decrypted-traffic-mirror ''
set delay-tcp-npu-session disable
set diameter-filter-profile ''
set diffserv-copy disable
set diffserv-forward disable
set diffserv-reverse disable
set diffservcode-forward ''
set diffservcode-rev ''
set disclaimer disable
set dlp-profile ''
set dnsfilter-profile ''
set dsri disable
set dstaddr-negate disable
set dstaddr6 ''
set dstaddr6-negate disable
set dynamic-shaping disable
set email-collect disable
set emailfilter-profile ''
set fec disable
set file-filter-profile ''
set firewall-session-dirty check-all
set fixedport disable
set fsso-agent-for-ntlm ''
set fsso-groups ''
set geoip-anycast disable
set geoip-match physical-location
set groups ''
set http-policy-redirect disable
set icap-profile ''
set identity-based-route ''
set inbound disable
set inspection-mode flow
set internet-service disable
set internet-service-custom ''
set internet-service-custom-group ''
set internet-service-group ''
set internet-service-name ''
set internet-service-negate disable
set internet-service-src disable
set internet-service-src-custom ''
set internet-service-src-custom-group ''
set internet-service-src-group ''
set internet-service-src-name ''
set internet-service-src-negate disable
set internet-service6 disable
set internet-service6-custom ''
set internet-service6-custom-group ''
set internet-service6-group ''
set internet-service6-name ''
set internet-service6-negate disable
set internet-service6-src disable
set internet-service6-src-custom ''
set internet-service6-src-custom-group ''
set internet-service6-src-group ''
set internet-service6-src-name ''
set internet-service6-src-negate disable
set ippool disable
set ips-sensor ''
set ips-voip-filter ''
set logtraffic utm
set logtraffic-start disable
set match-vip-only disable
set nat46 disable
set nat64 disable
set natinbound disable
set natip 0.0.0.0 0.0.0.0
set natoutbound disable
set network-service-dynamic ''
set network-service-src-dynamic ''
set np-acceleration enable
set ntlm disable
set ntlm-enabled-browsers ''
set ntlm-guest disable
set outbound enable
set passive-wan-health-measurement disable
set pcp-inbound disable
set pcp-outbound disable
set pcp-poolname ''
set per-ip-shaper ''
set permit-any-host disable
set permit-stun-host disable
set policy-expiry disable
set policy-expiry-date 0000-00-00 00:00:00
set policy-expiry-date-utc ''
set poolname ''
set poolname6 ''
set port-preserve enable
set profile-group ''
set profile-protocol-options default
set profile-type single
set radius-mac-auth-bypass disable
set redirect-url ''
set replacemsg-override-group ''
set reputation-direction destination
set reputation-direction6 destination
set reputation-minimum 0
set reputation-minimum6 0
set rtp-addr ''
set rtp-nat disable
set schedule-timeout disable
set sctp-filter-profile ''
set send-deny-packet disable
set service-negate disable
set session-ttl ''
set sgt ''
set sgt-check disable
set src-vendor-mac ''
set srcaddr-negate disable
set srcaddr6 ''
set srcaddr6-negate disable
set ssh-filter-profile ''
set ssh-policy-redirect disable
set status enable
set tcp-mss-receiver 0
set tcp-mss-sender 0
set tcp-session-without-syn disable
set timeout-send-rst disable
set tos ''
set tos-mask ''
set tos-negate disable
set traffic-shaper ''
set traffic-shaper-reverse ''
set users ''
set utm-status disable
set uuid 00000000-0000-0000-0000-000000000000
set videofilter-profile ''
set virtual-patch-profile ''
set vlan-cos-fwd 255
set vlan-cos-rev 255
set vlan-filter ''
set voip-profile ''
set vpntunnel ''
set waf-profile ''
set wanopt disable
set wanopt-detection active
set wanopt-passive-opt default
set wanopt-peer ''
set wanopt-profile ''
set wccp disable
set webcache disable
set webcache-https disable
set webfilter-profile ''
set webproxy-forward-server ''
set webproxy-profile ''
set ztna-device-ownership disable
set ztna-ems-tag ''
set ztna-ems-tag-secondary ''
set ztna-geo-tag ''
set ztna-policy-redirect disable
set ztna-status disable
set ztna-tags-match-logic or`,
  address: `set allow-routing disable
set associated-interface ''
set cache-ttl 0
set clearpass-spt unknown
set color 0
set comment ''
set country ''
set end-ip 0.0.0.0
set epg-name ''
set fabric-object disable
set filter ''
set fqdn ''
set fsso-group ''
set hw-model ''
set hw-vendor ''
set interface ''
set macaddr ''
set node-ip-only disable
set obj-id ''
set obj-tag ''
set obj-type ip
set organization ''
set os ''
set policy-group ''
set route-tag 0
set sdn ''
set sdn-addr-type private
set sdn-tag ''
set start-ip 0.0.0.0
set sub-type sdn
set subnet-name ''
set sw-version ''
set tag-detection-level ''
set tag-type ''
set tenant ''
set type ipmask
set uuid 00000000-0000-0000-0000-000000000000
set wildcard 0.0.0.0 0.0.0.0
set wildcard-fqdn ''
set ip ''
set category ''`,
  service: `set app-category ''
set app-service-type disable
set application ''
set category ''
set check-reset-range default
set color 0
set comment ''
set fabric-object disable
set helper auto
set icmpcode ''
set icmptype ''
set protocol TCP/UDP/SCTP
set protocol-number 0
set proxy disable
set sctp-portrange ''
set session-ttl ''
set tcp-halfclose-timer 0
set tcp-halfopen-timer 0
set tcp-rst-timer 0
set tcp-timewait-timer 0
set udp-idle-timer 0
set udp-portrange ''
set uuid 00000000-0000-0000-0000-000000000000
set iprange 0.0.0.0
set fqdn ''`,
  vip: `set add-nat46-route enable
set arp-reply enable
set color 0
set comment ''
set dns-mapping-ttl 0
set extaddr ''
set extport ''
set gratuitous-arp-interval 0
set gslb-domain-name ''
set gslb-hostname ''
set h2-support enable
set h3-support disable
set http-cookie-age 60
set http-cookie-domain ''
set http-cookie-domain-from-host disable
set http-cookie-generation 0
set http-cookie-path ''
set http-cookie-share same-ip
set http-ip-header disable
set http-ip-header-name ''
set http-multiplex disable
set http-multiplex-max-concurrent-request 0
set http-multiplex-max-request 0
set http-multiplex-ttl 15
set http-redirect disable
set https-cookie-secure disable
set id 0
set ipv6-mappedip ''
set ipv6-mappedport ''
set ldb-method static
set mapped-addr ''
set mappedport ''
set max-embryonic-connections 1000
set monitor ''
set nat-source-vip disable
set nat44 enable
set nat46 disable
set one-click-gslb-server disable
set outlook-web-access disable
set persistence none
set portforward disable
set portmapping-type 1-to-1
set protocol tcp
set server-type ''
set service ''
set src-filter ''
set src-vip-filter disable
set srcintf-filter ''
set ssl-accept-ffdhe-groups enable
set ssl-algorithm high
set ssl-certificate ''
set ssl-client-fallback enable
set ssl-client-rekey-count 0
set ssl-client-renegotiation secure
set ssl-client-session-state-max 1000
set ssl-client-session-state-timeout 30
set ssl-client-session-state-type both
set ssl-dh-bits 2048
set ssl-hpkp disable
set ssl-hpkp-age 5184000
set ssl-hpkp-backup ''
set ssl-hpkp-include-subdomains disable
set ssl-hpkp-primary ''
set ssl-hpkp-report-uri ''
set ssl-hsts disable
set ssl-hsts-age 5184000
set ssl-hsts-include-subdomains disable
set ssl-http-location-conversion disable
set ssl-http-match-host enable
set ssl-max-version tls-1.3
set ssl-min-version tls-1.1
set ssl-mode half
set ssl-pfs require
set ssl-send-empty-frags enable
set ssl-server-algorithm client
set ssl-server-max-version client
set ssl-server-min-version client
set ssl-server-renegotiation enable
set ssl-server-session-state-max 100
set ssl-server-session-state-timeout 60
set ssl-server-session-state-type both
set status enable
set type static-nat
set uuid 00000000-0000-0000-0000-000000000000
set weblogic-server disable
set websphere-server disable`,
};

const release = (number) => `#config-version=FGT60F-${number}-FW-build1:vdom=0`;
const keysOf = (firewall) => firewall.notUnderstood.map((each) => each.key);
const BAD6 = object('firewall address6', 'bad6', 'set ip6 2001:db8:bad::/64');
const negated6 = (header, flag = 'set srcaddr-negate enable') => read(config({ header, more: BAD6,
  policy: policy(base.replace('set srcaddr "all"', `set srcaddr "all"\nset srcaddr6 "bad6"\nset dstaddr6 "all"\n${flag}`)) }))
  .stages[0].rules.filter((rule) => rule.match.families.includes(6))
  .map((rule) => [rule.match.source.negated, rule.match.conditions.flat().map((each) => each.key)]);

test('C1: one negate flag covers IPv6 up to 7.2.0, its own flag from 7.2.3', () => {
  assert.deepEqual(negated6(release('7.0.12')), [[true, []]]);
  assert.deepEqual(negated6(release('7.2.0')), [[true, []]]);
  assert.deepEqual(negated6(release('7.2.3')), [[false, []]]);
  assert.deepEqual(negated6(release('7.4.4')), [[false, []]]);
  assert.deepEqual(negated6(release('7.4.4'), 'set srcaddr6-negate enable'), [[true, []]]);
  assert.deepEqual(negated6(release('6.4.9')), [[true, ['fortigate:negate-covers-ipv6:6.4.9']], [false, ['fortigate:negate-leaves-ipv6:6.4.9']]]);
});

test('C2, C3: a key holds the whole block, child blocks included', () => {
  const child = (address) => keysOf(read(config().replace('edit "port1"', `edit "port1"\nconfig newthing\nedit 1\nset ip ${address}\nnext\nend`)));
  assert.notDeepEqual(child('1.1.1.1'), child('2.2.2.2'));
  const route = (device) => read(config({ more: `${object('firewall address', 'o', 'set subnet 10.9.0.0 255.255.0.0')}
config router static\nedit 2\nset dstaddr "o"\nset device "${device}"\nnext\nend` }));
  assert.notDeepEqual(keysOf(route('port1')), keysOf(route('port2')));
  assert.deepEqual(route('port1').routes, []);
});

test('C4, C5: full-cone NAT and VRRP are not passed over', () => {
  const pool = object('firewall ippool', 'pool', 'set startip 203.0.113.5\nset endip 203.0.113.5\nset permit-any-host enable');
  assert.equal(small('set nat enable\nset ippool enable\nset poolname "pool"', { more: pool }).stages[0].rules[0].unread.length, 1);
  const vrrp = (ip) => read(config().replace('edit "port1"', `edit "port1"\nconfig vrrp\nedit 1\nset vrip ${ip}\nnext\nend`));
  assert.deepEqual(vrrp('10.0.1.254').notUnderstood.map((each) => each.scope), ['links']);
  assert.notDeepEqual(keysOf(vrrp('10.0.1.254')), keysOf(vrrp('10.0.1.253')));
});

test('C6: SD-WAN routes steer and are part of the key', () => {
  const steering = (dst) => read(config({ more: `config system sdwan\nset status enable\nconfig members\nedit 1\nset interface "wan1"\nnext\nend\nend
config router static\nedit 77\nset dst ${dst}\nset sdwan-zone "virtual-wan-link"\nnext\nend` })).steersTraffic.key;
  assert.notEqual(steering('10.0.0.0/8'), steering('172.16.0.0/12'));
  const alone = read(config({ more: 'config router static\nedit 77\nset dst 10.0.0.0/8\nset sdwan-zone "virtual-wan-link"\nnext\nend' }));
  assert.equal(alone.steersTraffic.yes, true);
});

test('C7: internet service changes are part of the condition', () => {
  const key = (number) => read(config({ more: object('firewall internet-service-append', '1', `set append-port ${number}`),
    policy: policy('set srcintf "port1"\nset dstintf "wan1"\nset srcaddr "all"\nset internet-service enable\nset internet-service-name "Google-Web"\nset action accept\nset schedule "always"') }))
    .stages[0].rules[0].match.conditions[0][0].key;
  assert.notEqual(key(80), key(8080));
});

test('I1: delete, purge and move change the table', () => {
  const two = `${policy(base, 1)}\n${policy(base, 2)}`;
  assert.deepEqual(ruleNames(read(config({ policy: `${two}\ndelete 1` }))), ['p2']);
  assert.deepEqual(ruleNames(read(config({ policy: `${two}\nmove 2 before 1` }))), ['p2', 'p1']);
  assert.deepEqual(ruleNames(read(config({ policy: `${two}\nmove 1 after 2` }))), ['p2', 'p1']);
  assert.deepEqual(ruleNames(read(config({ policy: `${two}\npurge` }))), []);
  assert.throws(() => read(config({ policy: `${two}\nmove 1 before 9` })), ReaderError);
  assert.deepEqual(read(config({ policy: 'set frobnicate 1' })).notUnderstood.map((each) => each.scope), ['policy']);
  assert.deepEqual(read(config({ policy: `${two}\nclone 1 to 3` })).notUnderstood.map((each) => each.scope), ['policy']);
});

test('I2, I3: unknown statements and missing members in groups', () => {
  const zone = object('system zone', 'z', 'set interface "port1"\nset intrazone allow\nappend interface "port2"');
  assert.equal(read(config({ more: zone, policy: policy(base) })).notUnderstood.length, 1);
  const group = object('firewall schedule group', 'g', 'set member "r"\nappend member "always"');
  assert.equal(small('set schedule "g"', { more: group }).stages[0].rules[0].unread.length, 1);
  for (const body of ['set member "v1"\nappend member "v2"', 'set member "v1" "nope"']) {
    const firewall = read(config({ more: `${VIP}\n${object('firewall vipgrp', 'vg', body)}`, policy: policy(toVip.replace('"v1"', '"vg"')) }));
    assert.equal(firewall.stages[0].rules[0].unread.length, 1, body);
  }
});

test('I4: settings and overrides that change forwarding', () => {
  for (const line of ['set multicast-skip-policy enable', 'set asymroute enable']) {
    assert.equal(read(config({ settings: line })).notUnderstood.length, 1, line);
  }
  assert.deepEqual(read(config({ settings: 'set multicast-skip-policy disable\nset asymroute disable' })).notUnderstood, []);
  const geography = (start) => read(config({ more: `${object('firewall address', 'us', 'set type geography\nset country "US"')}
${object('system geoip-override', 'mine', `set country-id "A0"\nconfig ip-range\nedit 1\nset start-ip ${start}\nnext\nend`)}`,
    policy: policy(base.replace('set dstaddr "all"', 'set dstaddr "us"')) })).stages[0].rules[0].match.destination.conditions[0].key;
  assert.notEqual(geography('192.0.2.1'), geography('192.0.2.2'));
});

test('I5: a VIP on an unknown interface is unread, not a crash', () => {
  const firewall = read(config({ more: VIP.replace('"wan1"', '"nolink"'),
    policy: `${policy('set srcintf "port2"\nset dstintf "any"\nset srcaddr "all"\nset dstaddr "all"\nset action accept\nset schedule "always"\nset service "ALL"\nset nat enable')}\n${policy(toVip, 2)}` }));
  assert.equal(firewall.dnat[0].unread.length > 0, true);
});

test('I6: blocks in full form read as the short ones do', () => {
  const more = `${object('firewall address', 'a', `set subnet 10.0.1.0 255.255.255.0\n${FULL.address}`)}
${object('firewall service custom', 's', `set tcp-portrange 80\n${FULL.service}`)}
${object('firewall vip', 'v1', `set extip 203.0.113.3\nset mappedip "10.0.2.10"\nset extintf "wan1"\n${FULL.vip}`)}`;
  const first = policy(`${base.replace('set srcaddr "all"', 'set srcaddr "a"').replace('"ALL"', '"s"')}\nset nat disable\n${FULL.policy}`);
  const firewall = read(config({ more, policy: `${first}\n${policy(toVip, 2)}` }));
  assert.deepEqual(firewall.notUnderstood, []);
  assert.deepEqual(firewall.stages[0].rules.flatMap((rule) => rule.unread), []);
  assert.deepEqual(firewall.dnat.flatMap((rule) => rule.unread), []);
  assert.deepEqual([addr(ruleOf(firewall, 'p1').match.source), svc(ruleOf(firewall, 'p1').match.services)], [['10.0.1.0/24'], ['6/80']]);
});

test('I6: a route with default values written out is still a route', () => {
  const route = read(config({ more: `config router static\nedit 1\nset dst 10.9.0.0 255.255.0.0\nset device "wan1"\nset dstaddr ''\nset internet-service 0\nset sdwan-zone ''\nset vrf unspecified\nset blackhole disable\nnext\nend` }));
  assert.deepEqual([route.routes.length, route.notUnderstood, route.steersTraffic.yes], [1, [], false]);
});

test('I7: match-vip on a deny that names a VIP and addresses is a condition', () => {
  const two = `${VIP}\n${VIP.replace('"v1"', '"v2"').replace('203.0.113.3', '203.0.113.4')}`;
  const firewall = read(config({ more: two, policy: `${policy(deny.replace('"all"\nset schedule', '"v1" "all"\nset schedule'))}\n${policy(toVip.replace('"v1"', '"v2"'), 2)}` }));
  const extra = ruleOf(firewall, 'p1 (other VIP traffic)');
  assert.deepEqual([extra.match.dnat, extra.match.conditions.flat().map((each) => each.key)], [['v2'], ['fortigate:match-vip-with-vip:7.4.4']]);
});

test('minor: names with quotes, several ports, gateways from DHCP, proxy ARP, VLAN tags and clocks', () => {
  const quoted = (mask) => read(config({ more: object('firewall address', 'a\\"b', `set subnet 10.0.1.0 ${mask}`),
    policy: policy(`${base.replace('set srcaddr "all"', 'set srcaddr "a\\"b"')}\nset frobnicate 1`) })).stages[0].rules[0].unread[0].key;
  assert.notEqual(quoted('255.255.255.0'), quoted('255.255.0.0'));
  const two = VIP.replace('set extintf', 'set portforward enable\nset extport 80 81\nset extintf');
  assert.equal(read(config({ more: two, policy: policy(toVip) })).dnat[0].unread.length, 1);
  const dhcp = read(config({ more: 'config router static\nedit 1\nset device "wan1"\nset dynamic-gateway enable\nnext\nend' }));
  assert.deepEqual(dhcp.notUnderstood.map((each) => each.scope), ['routes']);
  const quiet = read(config({ more: VIP.replace('set extintf', 'set arp-reply disable\nset extintf'), policy: policy(toVip) }));
  assert.equal(quiet.notCompared[0].what, 'proxy ARP, which is off for virtual IP v1');
  const vlan = read(config().replace('edit "port1"', 'edit "port1"\nset vlanid 5\nset interface "port2"'));
  assert.deepEqual(vlan.notCompared, []);
  const timed = small('set schedule "r"', { more: object('firewall schedule recurring', 'r', 'set day monday\nset start 09:00\nset end 17:00') });
  assert.equal(timed.notCompared[0].what, 'the clock and time zone, which decide when schedules apply');
});

test('allowaccess on an interface is listed as traffic to the firewall itself', () => {
  const found = (text) => read(text).notCompared.map((each) => [each.what, each.lines.length]);
  const open = (statement) => config().replace('edit "wan1"', `edit "wan1"\n${statement}`);
  assert.deepEqual(found(open('set allowaccess ping https ssh')), [['traffic to the firewall itself (allowaccess)', 1]]);
  assert.deepEqual(found(open('config ipv6\nset ip6-allowaccess https\nend')), [['traffic to the firewall itself (allowaccess)', 1]]);
  assert.deepEqual(found(open("set allowaccess ''")), []);
});

// ---- packets through the sample office ----

const office = read(sample);
const { leftId } = pairLinks(office, office, []);
const PROTOCOLS = { tcp: 6, udp: 17, icmp: 1, gre: 47 };
/** What the office does with one new session: 'drop', or the link it leaves by and what was rewritten. */
function send([from, source, protocol, destination, port, to]) {
  const address = parseIp(destination);
  const icmp = protocol === 'icmp';
  const { outcome } = outcomeOf(office, 'left', leftId, {
    ingress: leftId.get(from), egress: leftId.get(to ?? from), protocol: PROTOCOLS[protocol], family: address.family,
    source: parseIp(source).value, destination: address.value, sourcePort: icmp ? 0 : 40000,
    destinationPort: icmp ? port * 256 : port, conditions: new Map(),
  });
  if (outcome.kind !== 'forward') return outcome.kind;
  const text = (value) => formatRange({ family: address.family, low: value, high: value });
  const out = [...leftId].find(([, id]) => id === outcome.egress)[0];
  const { offset, portOffset } = outcome.destination;
  return [out, offset || portOffset ? `to ${text(address.value + offset)}:${port + portOffset}` : '', outcome.source ? `from ${outcome.source}` : '']
    .filter(Boolean).join(' ');
}

test('office packets: one hit and one near miss for every rule', () => {
  const nat = 'wan1 from 203.0.113.2';
  const cases = [
    // [rule, packet that hits it, result, near miss, result]
    [1, ['internal1', '10.1.10.200', 'tcp', '192.0.2.9', 443], 'drop', ['internal1', '10.1.10.201', 'tcp', '192.0.2.9', 443], nat],
    [2, ['internal1', '10.1.10.5', 'udp', '192.0.2.9', 443], nat, ['internal1', '10.1.10.5', 'udp', '192.0.2.9', 444], 'drop'],
    [3, ['internal1', '10.1.10.5', 'tcp', '192.0.2.9', 53], nat, ['internal1', '10.1.10.5', 'tcp', '192.0.2.9', 123], 'drop'],
    [4, ['internal1', '10.1.10.5', 'icmp', '192.0.2.9', 8], nat, ['internal1', '10.1.10.5', 'icmp', '192.0.2.9', 13], 'drop'],
    [5, ['internal1', '10.1.10.5', 'tcp', '10.1.20.10', 22], 'internal2', ['internal1', '10.1.10.5', 'tcp', '10.1.20.11', 22], 'drop'],
    [6, ['internal1', '10.1.10.5', 'tcp', '10.1.20.20', 445], 'internal2', ['internal1', '10.1.10.5', 'tcp', '10.1.20.20', 446], 'drop'],
    [7, ['internal1', '10.1.10.5', 'gre', '10.9.1.1', 0], 'hq-vpn', ['internal3', '10.1.30.5', 'gre', '10.9.1.1', 0], 'drop'],
    [8, ['internal1', '2001:db8:1:10::5', 'tcp', '2001:db8:9::1', 443], 'wan1', ['internal1', '2001:db8:1:11::5', 'tcp', '2001:db8:9::1', 443], 'drop'],
    [9, ['internal2', '10.1.20.17', 'tcp', '198.51.100.9', 443], nat, ['internal2', '10.1.20.10', 'tcp', '198.51.100.9', 443], 'drop'],
    [10, ['internal3', '10.1.30.5', 'udp', '192.0.2.9', 53], nat, ['internal3', '10.1.30.5', 'udp', '192.0.2.9', 123], 'drop'],
    [11, ['wan1', '192.0.2.9', 'tcp', '203.0.113.3', 443], 'internal2 to 10.1.20.10:443', ['wan1', '192.0.2.9', 'tcp', '203.0.113.3', 444], 'same-link'],
    [12, ['wan1', '198.51.100.130', 'tcp', '203.0.113.3', 8443], 'internal2 to 10.1.20.10:22', ['wan1', '198.51.100.1', 'tcp', '203.0.113.3', 8443], 'drop'],
    [13, ['wan1', '198.51.100.130', 'tcp', '203.0.113.4', 22], 'internal2 to 10.1.20.20:22', ['wan1', '198.51.100.130', 'tcp', '203.0.113.4', 23], 'drop'],
    [14, ['hq-vpn', '10.9.1.1', 'tcp', '10.1.20.10', 443], 'internal2', ['hq-vpn', '10.9.1.1', 'tcp', '10.1.20.10', 22], 'drop'],
    [15, ['hq-vpn', '10.9.5.5', 'tcp', '10.1.10.80', 3389], 'internal1', ['hq-vpn', '10.9.5.5', 'tcp', '10.1.10.81', 3389], 'drop'],
  ];
  for (const [rule, hit, wanted, miss, otherwise] of cases) {
    assert.equal(send(hit), wanted, `rule ${rule} hit`);
    assert.equal(send(miss), otherwise, `rule ${rule} near miss`);
  }
});

test('office packets: private addresses are not reachable from outside, and the file server leaves as its public address', () => {
  assert.equal(send(['wan1', '198.51.100.130', 'tcp', '10.1.20.10', 443]), 'drop');
  assert.equal(send(['wan1', '198.51.100.130', 'tcp', '10.1.20.20', 22]), 'drop');
  assert.equal(send(['internal2', '10.1.20.20', 'tcp', '198.51.100.9', 443]), 'wan1 from 203.0.113.4');
});

const FULL_INTERFACE = `set ac-name ''
set aggregate ''
set aggregate-type physical
set algorithm L4
set alias ''
set allowaccess ''
set ap-discover enable
set arpforward enable
set atm-protocol none
set auth-cert ''
set auth-portal-addr ''
set auth-type auto
set auto-auth-extension-device disable
set bandwidth-measure-time 0
set bfd global
set bfd-desired-min-tx 250
set bfd-detect-mult 3
set bfd-required-min-rx 250
set broadcast-forward disable
set cli-conn-status 0
set color 0
set dedicated-to none
set default-purdue-level 3
set defaultgw enable
set description ''
set detected-peer-mtu 0
set detectprotocol ping
set detectserver ''
set device-identification disable
set device-user-identification enable
set devindex 0
set dhcp-broadcast-flag enable
set dhcp-client-identifier ''
set dhcp-relay-agent-option enable
set dhcp-relay-allow-no-end-option disable
set dhcp-relay-circuit-id ''
set dhcp-relay-interface ''
set dhcp-relay-interface-select-method auto
set dhcp-relay-ip ''
set dhcp-relay-link-selection 0.0.0.0
set dhcp-relay-request-all-server disable
set dhcp-relay-service disable
set dhcp-relay-source-ip 0.0.0.0
set dhcp-relay-type regular
set dhcp-renew-time 0
set dhcp-smart-relay disable
set disc-retry-timeout 1
set distance 5
set dns-server-override enable
set dns-server-protocol cleartext
set drop-fragment disable
set drop-overlapped-fragment disable
set eap-ca-cert ''
set eap-identity ''
set eap-method ''
set eap-password ''
set eap-supplicant disable
set eap-user-cert ''
set egress-cos disable
set egress-shaping-profile ''
set estimated-downstream-bandwidth 0
set estimated-upstream-bandwidth 0
set explicit-ftp-proxy disable
set explicit-web-proxy disable
set external disable
set fail-action-on-extender soft-restart
set fail-alert-interfaces ''
set fail-alert-method link-down
set fail-detect disable
set fail-detect-option link-down
set fortilink disable
set fortilink-backup-link 0
set fortilink-neighbor-detect fortilink
set fortilink-split-interface enable
set forward-domain 0
set forward-error-correction none
set gateway-address 0.0.0.0
set gwaddr 0.0.0.0
set gwdetect disable
set ha-priority 1
set icmp-accept-redirect enable
set icmp-send-redirect enable
set ident-accept disable
set idle-timeout 0
set ike-saml-server ''
set inbandwidth 0
set ingress-cos disable
set ingress-shaping-profile ''
set ingress-spillover-threshold 0
set interconnect-profile default
set interface ''
set internal 0
set ip-managed-by-fortiipam inherit-global
set ipmac disable
set ips-sniffer-mode disable
set ipunnumbered 0.0.0.0
set l2forward disable
set l2tp-client disable
set lacp-ha-secondary enable
set lacp-mode active
set lacp-speed slow
set lcp-echo-interval 5
set lcp-max-echo-fails 3
set link-up-delay 50
set lldp-network-policy ''
set lldp-reception vdom
set lldp-transmission vdom
set macaddr 00:00:00:00:00:00
set managed-subnetwork-size 256
set management-ip 0.0.0.0 0.0.0.0
set measured-downstream-bandwidth 0
set measured-upstream-bandwidth 0
set member ''
set min-links 1
set min-links-down operational
set mirroring-direction ''
set mirroring-port ''
set mode static
set monitor-bandwidth disable
set mtu 1500
set mtu-override disable
set mux-type llc-encaps
set ndiscforward enable
set netbios-forward disable
set netflow-sampler disable
set np-qos-profile 0
set outbandwidth 0
set padt-retry-timeout 1
set password ''
set phy-mode vdsl
set ping-serv-status 0
set poe enable
set polling-interval 20
set port-mirroring disable
set pppoe-unnumbered-negotiate enable
set pptp-auth-type auto
set pptp-client disable
set pptp-password ''
set pptp-server-ip 0.0.0.0
set pptp-timeout 0
set pptp-user ''
set preserve-session-route disable
set priority 1
set priority-override enable
set proxy-captive-portal disable
set pvc-atm-qos ubr
set pvc-chan 0
set pvc-crc 2
set pvc-pcr 0
set pvc-scr 0
set pvc-vlan-id 7
set pvc-vlan-rx-id 7
set pvc-vlan-rx-op pass-through
set pvc-vlan-tx-id 7
set pvc-vlan-tx-op remove
set reachable-time 30000
set redundant-interface ''
set remote-ip 0.0.0.0 0.0.0.0
set replacemsg-override-group ''
set retransmission enable
set ring-rx 0
set ring-tx 0
set role undefined
set sample-direction both
set sample-rate 2000
set secondary-IP disable
set security-8021x-dynamic-vlan-id 0
set security-8021x-master ''
set security-8021x-member-mode switch
set security-8021x-mode default
set security-exempt-list ''
set security-external-logout ''
set security-external-web ''
set security-groups ''
set security-mac-auth-bypass disable
set security-mode none
set security-redirect-url ''
set service-name ''
set sflow-sampler disable
set sfp-dsl disable
set sfp-dsl-adsl-fallback disable
set sfp-dsl-autodetect enable
set sfp-dsl-mac 00:00:00:00:00:00
set snmp-index 0
set speed auto
set spillover-threshold 0
set src-check enable
set status up
set stp disable
set stp-edge disable
set stp-ha-secondary priority-adjust
set stpforward disable
set stpforward-mode rpl-all-ext-id
set subst disable
set substitute-dst-mac 00:00:00:00:00:00
set sw-algorithm default
set swc-first-create 0
set swc-vlan 0
set switch ''
set switch-controller-access-vlan disable
set switch-controller-arp-inspection disable
set switch-controller-dhcp-snooping disable
set switch-controller-dhcp-snooping-option82 disable
set switch-controller-dhcp-snooping-verify-mac disable
set switch-controller-dynamic ''
set switch-controller-feature none
set switch-controller-igmp-snooping disable
set switch-controller-igmp-snooping-fast-leave disable
set switch-controller-igmp-snooping-proxy disable
set switch-controller-iot-scanning disable
set switch-controller-learning-limit 0
set switch-controller-mgmt-vlan 4094
set switch-controller-nac ''
set switch-controller-netflow-collect disable
set switch-controller-offload disable
set switch-controller-offload-gw disable
set switch-controller-offload-ip 0.0.0.0
set switch-controller-rspan-mode disable
set switch-controller-source-ip outbound
set switch-controller-traffic-policy ''
set system-id 00:00:00:00:00:00
set system-id-type auto
set tc-mode ptm
set tcp-mss 0
set trunk disable
set trust-ip-1 0.0.0.0 0.0.0.0
set trust-ip-2 0.0.0.0 0.0.0.0
set trust-ip-3 0.0.0.0 0.0.0.0
set trust-ip6-1 ::/0
set trust-ip6-2 ::/0
set trust-ip6-3 ::/0
set username ''
set vci 35
set vectoring enable
set vindex 0
set vlan-protocol 8021q
set vlanforward disable
set vlanid 0
set vpi 0
set vrf 0
set vrrp-virtual-mac disable
set wccp disable
set weight 0
set wifi-5g-threshold -78
set wifi-acl deny
set wifi-ap-band any
set wifi-auth PSK
set wifi-auto-connect enable
set wifi-auto-save disable
set wifi-broadcast-ssid enable
set wifi-dns-server1 0.0.0.0
set wifi-dns-server2 0.0.0.0
set wifi-encrypt AES
set wifi-fragment-threshold 2346
set wifi-gateway 0.0.0.0
set wifi-key ''
set wifi-keyindex 1
set wifi-mac-filter disable
set wifi-passphrase ''
set wifi-radius-server ''
set wifi-rts-threshold 2346
set wifi-security wpa-personal
set wifi-ssid fortinet
set wifi-usergroup ''
set wins-ip 0.0.0.0`;
const FULL_IPV6 = `set ip6-mode static
set nd-mode basic
set nd-cert ''
set nd-security-level 0
set nd-timestamp-delta 300
set nd-timestamp-fuzz 1
set nd-cga-modifier ''
set ip6-dns-server-override enable
set ip6-allowaccess ''
set ip6-send-adv disable
set icmp6-send-redirect enable
set ip6-manage-flag disable
set ip6-other-flag disable
set ip6-max-interval 600
set ip6-min-interval 198
set ip6-link-mtu 0
set ra-send-mtu enable
set ip6-reachable-time 0
set ip6-retrans-time 0
set ip6-default-life 1800
set ip6-hop-limit 0
set autoconf disable
set unique-autoconf-addr disable
set interface-identifier ::
set ip6-prefix-mode dhcp6
set ip6-delegated-prefix-iaid 0
set ip6-upstream-interface ''
set ip6-subnet ::/0
set dhcp6-relay-service disable
set dhcp6-relay-type regular
set dhcp6-relay-source-interface disable
set dhcp6-relay-ip ''
set dhcp6-relay-source-ip ::
set dhcp6-relay-interface-id ''
set dhcp6-client-options ''
set dhcp6-prefix-delegation disable
set dhcp6-information-request disable
set cli-conn6-status 0
set vrrp-virtual-mac6 disable
set vrip6_link_local ::`;
const FULL_SETTINGS = `set allow-linkdown-path disable
set allow-subnet-overlap disable
set application-bandwidth-tracking disable
set asymroute disable
set asymroute-icmp disable
set asymroute6 disable
set asymroute6-icmp disable
set auxiliary-session disable
set bfd disable
set bfd-desired-min-tx 250
set bfd-detect-mult 3
set bfd-dont-enforce-src-port disable
set bfd-required-min-rx 250
set block-land-attack disable
set central-nat disable
set comments ''
set default-app-port-as-service enable
set default-policy-expiry-days 30
set default-voip-alg-mode proxy-based
set deny-tcp-with-icmp disable
set detect-unknown-esp enable
set device ''
set dhcp-proxy disable
set dhcp-proxy-interface ''
set dhcp-proxy-interface-select-method auto
set dhcp-server-ip ''
set dhcp6-server-ip ''
set discovered-device-timeout 28
set dyn-addr-session-check disable
set ecmp-max-paths 255
set email-portal-check-dns enable
set ext-resource-session-check disable
set firewall-session-dirty check-all
set fqdn-session-check disable
set fw-session-hairpin disable
set gateway 0.0.0.0
set gateway6 ::
set h323-direct-model disable
set http-external-dest fortiweb
set ike-dn-format with-space
set ike-policy-route disable
set ike-port 500
set ike-quick-crash-detect disable
set ike-session-resume disable
set ike-tcp-port 4500
set internet-service-app-ctrl-size 32768
set internet-service-database-cache disable
set ip 0.0.0.0 0.0.0.0
set ip6 ::/0
set lan-extension-controller-addr ''
set link-down-access enable
set lldp-reception global
set lldp-transmission global
set location-id 0.0.0.0
set mac-ttl 300
set manageip ''
set manageip6 ::/0
set multicast-forward enable
set multicast-skip-policy disable
set multicast-ttl-notchange disable
set nat46-force-ipv4-packet-forwarding disable
set nat46-generate-ipv6-fragment-header disable
set nat64-force-ipv6-packet-forwarding enable
set ngfw-mode profile-based
set opmode nat
set policy-offload-level disable
set prp-trailer-action disable
set sccp-port 2000
set sctp-session-without-init disable
set ses-denied-traffic disable
set sip-expectation disable
set sip-nat-trace enable
set sip-ssl-port 5061
set sip-tcp-port 5060
set sip-udp-port 5060
set snat-hairpin-traffic enable
set status enable
set strict-src-check disable
set tcp-session-without-syn disable
set utf8-spam-tagging enable
set v4-ecmp-mode source-ip-based
set vdom-type traffic
set vpn-stats-log ipsec pptp l2tp ssl
set vpn-stats-period 600
set wccp-cache-engine disable`;
const FULL_ADDRESS6 = `set cache-ttl 0
set color 0
set comment ''
set country ''
set end-ip ::
set epg-name ''
set fabric-object disable
set fqdn ''
set host ::
set host-type any
set macaddr ''
set obj-id ''
set route-tag 0
set sdn ''
set sdn-tag ''
set start-ip ::
set template ''
set tenant ''
set type ipprefix
set uuid 00000000-0000-0000-0000-000000000000`;

test('I6: interface, IPv6, settings and IPv6 address blocks in full form read cleanly', () => {
  const full = config({ settings: FULL_SETTINGS, more: object('firewall address6', 'six', `set ip6 2001:db8::/32\n${FULL_ADDRESS6}`),
    policy: policy(base.replace('set srcaddr "all"', 'set srcaddr "all"\nset srcaddr6 "six"\nset dstaddr6 "six"')) })
    .replace('set ip 10.0.1.1 255.255.255.0', `set ip 10.0.1.1 255.255.255.0\n${FULL_INTERFACE}\nconfig ipv6\nset ip6-address 2001:db8:1::1/64\n${FULL_IPV6}\nend`);
  const firewall = read(full);
  assert.deepEqual(firewall.notUnderstood, []);
  assert.deepEqual(firewall.stages[0].rules.flatMap((rule) => rule.unread), []);
  assert.deepEqual([firewall.links[1].addresses.length, firewall.links[1].enabled, firewall.learnsRoutes.yes, firewall.notCompared], [2, true, false, []]);
});

// ---- review round 2 ----

const twoRoutes = (header, one = '', two = 'set priority 1') => read(config({ header, more: `config router static
edit 1\nset device "wan1"\nset gateway 203.0.113.1\n${one}\nnext
edit 2\nset device "port2"\nset gateway 10.0.2.254\n${two}\nnext\nend` }));
const preferences = (firewall) => firewall.routes.map((route) => route.preference - 10 * 65536);

test('R1: the default priority of a static route follows the release', () => {
  for (const [number, expected] of [['7.0.0', 0], ['7.0.12', 1], ['7.0.14', 1], ['7.2.0', 1], ['7.4.4', 1], ['7.6.0', 1]]) {
    const firewall = twoRoutes(release(number));
    assert.deepEqual([preferences(firewall), firewall.notUnderstood], [[expected, 1], []], number);
  }
  assert.deepEqual(preferences(twoRoutes(release('7.0.0'), 'set priority 1')), [1, 1]);
});

test('R1: in a release with no stated default, a tie with an unwritten priority is not understood', () => {
  for (const header of [release('7.0.5'), release('6.4.9'), release('8.0.0'), '']) {
    const firewall = twoRoutes(header);
    assert.deepEqual(firewall.notUnderstood.map((each) => [each.scope, each.shared]), [['routes', header !== '']], header);
  }
  assert.notDeepEqual(keysOf(twoRoutes(release('6.4.9'))), keysOf(twoRoutes(release('6.4.9'), '', 'set priority 5')));
  assert.notDeepEqual(keysOf(twoRoutes(release('6.4.9'))), keysOf(twoRoutes(release('8.0.0'))));
  // No tie, no doubt: a different distance, or both priorities written.
  assert.deepEqual(twoRoutes(release('6.4.9'), '', 'set distance 20').notUnderstood, []);
  assert.deepEqual(twoRoutes(release('6.4.9'), 'set priority 2').notUnderstood, []);
});

test('R1: the 7.6 spelling of the default service protocol', () => {
  const read76 = (body) => read(config({ header: release('7.6.0'), more: object('firewall service custom', 's', `set protocol TCP/UDP/UDP-Lite/SCTP\n${body}`),
    policy: policy(base.replace('"ALL"', '"s"')) })).stages[0].rules[0];
  const rule = read76("set tcp-portrange 80\nset udplite-portrange ''");
  assert.deepEqual([rule.unread, svc(rule.match.services)], [[], ['6/80']]);
  assert.equal(read76('set udplite-portrange 80').unread.length, 1);
});

test('the key of the learned routes follows protocols and policies, not descriptions', () => {
  const text = `config router prefix-list
edit "P"
config rule
edit 1
set prefix 10.0.0.0 255.0.0.0
next
end
next
end
config router route-map
edit "IN"
config rule
edit 1
set match-ip-address "P"
next
end
next
end
config router bgp
set as 65000
config neighbor
edit "203.0.113.1"
set remote-as 65001
set route-map-in "IN"
set password ENC abc
next
end
end`;
  const learns = (more) => read(config({ more })).learnsRoutes;
  const base = learns(text);
  assert.match(base.key, /^fortigate:/);
  assert.ok(base.lines.length > 0);
  for (const [from, to] of [['edit "203.0.113.1"', 'edit "203.0.113.4"'], ['set route-map-in "IN"', 'set route-map-out "IN"'], ['10.0.0.0 255.0.0.0', '10.0.0.0 255.128.0.0']]) {
    assert.notEqual(learns(text.replace(from, to)).key, base.key, to);
  }
  assert.equal(learns(text.replace('set remote-as 65001', 'set remote-as 65001\nset description "the provider"')).key, base.key);
  // An export may write the same secret anew; a plain one does not change by itself.
  assert.equal(learns(text.replace('ENC abc', 'ENC xyz')).key, base.key);
  assert.notEqual(learns(text.replace('ENC abc', '"other"')).key, base.key);
  const notCompared = (more) => read(config({ more })).notCompared.map((each) => each.what);
  assert.ok(notCompared(text).includes('passwords and keys of routing protocols'));
  assert.ok(!notCompared(text.replace('set password ENC abc', '')).includes('passwords and keys of routing protocols'));
  assert.equal(read(config()).learnsRoutes.key, '');
  const dhcp = (distance) => learns(`config system interface\nedit "wan9"\nset mode dhcp\nset distance ${distance}\nnext\nend`).key;
  assert.notEqual(dhcp(5), dhcp(200));
});

test('the key of the learned routes holds the whole config but rules, NAT, objects and remarks', () => {
  const bgp = 'config router bgp\nset as 65000\nend';
  const key = (more = '', rules = base) => read(config({ more: `${bgp}\n${more}`, policy: policy(rules) })).learnsRoutes.key;
  const before = key();
  for (const more of ['config system interface\nedit "port2"\nset status down\nend', 'config system interface\nedit "port2"\nset mtu 1400\nend',
    'config router static\nedit 1\nset dst 192.0.2.9 255.255.255.255\nnext\nend', 'config firewall local-in-policy\nedit 1\nset action deny\nnext\nend']) {
    assert.notEqual(key(more), before, more);
  }
  assert.equal(key(`config system global
set hostname "other"
end
config firewall address
edit "H"
set subnet 10.0.2.9 255.255.255.255
next
end
config firewall vip
edit "V"
set extip 203.0.113.3
set mappedip "10.0.2.9"
next
end
config log syslogd setting
set status enable
end
config system admin
edit "x"
next
end`, `${base}\nset logtraffic all`), before);
  const described = config({ more: bgp, policy: policy(base) }).replace('set ip 10.0.2.1', 'set description "bgp as 65001"\n        set ip 10.0.2.1');
  assert.equal(read(described).learnsRoutes.key, before);
  // An object that the filter on the firewall itself names is part of it.
  const local = (address) => key(`config firewall address\nedit "H"\nset subnet ${address} 255.255.255.255\nnext\nend\nconfig firewall local-in-policy\nedit 1\nset srcaddr "H"\nnext\nend`);
  assert.notEqual(local('10.0.2.9'), local('10.0.2.8'));
});

// ---- wave 2 ----

test('A: what an interface without IPv6 does with IPv6 is not settled', () => {
  assert.deepEqual(read(sample).links.map((link) => [link.name, link.carries]),
    [['wan1', undefined], ['internal1', undefined], ['internal2', { 6: null }], ['internal3', { 6: null }], ['hq-vpn', { 6: null }]]);
  const carries = (ipv6) => read(config().replace('edit "port1"', `edit "port1"\nconfig ipv6\n${ipv6}\nend`)).links[1].carries;
  assert.equal(carries('set ip6-mode dhcp'), undefined);
  assert.equal(carries('set autoconf enable'), undefined);
  assert.equal(carries('config ip6-extra-addr\nedit 2001:db8::1/64\nnext\nend'), undefined);
  assert.deepEqual(carries('set ip6-address ::/0'), { 6: null });
});

test('B: only conditions true for some traffic and false for other are real', () => {
  const more = `config firewall address
edit "f"\nset type fqdn\nset fqdn "a.example.com"\nnext
edit "w"\nset type wildcard-fqdn\nset wildcard-fqdn "*.example.com"\nnext
edit "g"\nset type geography\nset country "US"\nnext
edit "m"\nset type mac\nset macaddr "00:00:5e:00:53:01"\nnext
end
config user local\nedit "ann"\nset type password\nnext\nedit "off"\nset status disable\nnext\nend
config user group\nedit "staff"\nset member "ann"\nnext\nedit "nobody"\nnext\nend
config firewall schedule recurring\nedit "work"\nset day monday\nset start 09:00\nset end 17:00\nnext\nend
config firewall schedule onetime\nedit "once"\nset start 09:00 2026/12/24\nset end 09:00 2026/12/25\nnext\nend`;
  const real = (from, to) => {
    const { match } = read(config({ more, policy: policy(base.replace(from, to)) })).stages[0].rules[0];
    return [...match.destination.conditions, ...match.services.conditions, ...match.conditions.flat()].map((each) => each.real === true);
  };
  const dst = (name) => real('set dstaddr "all"', `set dstaddr "${name}"`);
  assert.deepEqual([dst('f'), dst('w'), dst('g'), dst('m')], [[true], [true], [true], [false]]);
  const also = (line) => real('set service "ALL"', `set service "ALL"\n${line}`);
  assert.deepEqual(also('set groups "staff" "nobody" "ghost"'), [true, false, false]);
  assert.deepEqual(also('set users "ann" "off"'), [true, false]);
  assert.deepEqual(also('set application 15832'), [true]);
  assert.deepEqual(real('"always"', '"work"'), [true]);
  assert.deepEqual(real('"always"', '"once"'), [false]);
  assert.deepEqual(real('"ALL"', '"NTP"'), [false]);
  assert.deepEqual(real('set dstaddr "all"', 'set internet-service enable\nset internet-service-name "Google-DNS"'), [true]);
});

test('C: a route, VIP or central NAT rule with an unknown option is kept and said to be unread', () => {
  const more = `config router static\nedit 1\nset dst 10.9.0.0/16\nset device "port1"\nset x-knob 1\nnext\nend
${VIP}`.replace('set extintf "wan1"', 'set extintf "wan1"\nset x-knob 1');
  const vip = read(config({ more, policy: policy(base.replace('"all"\nset action', '"v1"\nset action').replace('set dstaddr "all"', 'set dstaddr "v1"').replace('"port1"', '"wan1"').replace('set dstintf "wan1"', 'set dstintf "port2"')) }));
  assert.equal(vip.routes.length, 1);
  assert.equal(vip.dnat.length, 1);
  assert.ok(vip.dnat[0].unread.length);
  assert.deepEqual(vip.notUnderstood.map((each) => each.scope).sort(), ['nat', 'routes']);
  const central = read(config({ settings: 'set central-nat enable', policy: policy(base), more: 'config firewall central-snat-map\nedit 1\nset srcintf "port1"\nset dstintf "wan1"\nset orig-addr "all"\nset dst-addr "all"\nset x-knob 1\nnext\nend' }));
  assert.equal(central.snat.length, 1);
  assert.ok(central.snat[0].unread.length);
  assert.deepEqual(central.notUnderstood.map((each) => each.scope), ['nat']);
});

test('4: a predefined name is read from its definition in the config, and is a condition without one', () => {
  const more = `config firewall service custom
edit "NTP"\nset tcp-portrange 123\nset udp-portrange 123\nnext
edit "ESP"\nset protocol IP\nset protocol-number 50\nnext
edit "PING6"\nset protocol ICMP6\nset icmptype 128\nnext
edit "HTTP"\nset tcp-portrange 8080\nnext
end`;
  const services = (name, extra) => read(config({ more: extra, policy: policy(base.replace('"ALL"', `"${name}"`)) })).stages[0].rules[0].match.services;
  const ports = (name) => services(name, more).terms.map((term) => [term.protocol, term.destinationPorts, term.icmp?.type ?? null]);
  assert.deepEqual(ports('NTP'), [[6, [123, 123], null], [17, [123, 123], null]]);
  assert.deepEqual(ports('ESP'), [[50, null, null]]);
  assert.deepEqual(ports('PING6'), [[58, null, 128]]);
  assert.deepEqual(ports('HTTP'), [[6, [8080, 8080], null]]);
  const bare = services('NTP', '');
  assert.deepEqual([bare.terms.length, bare.conditions.length], [0, 1]);
});

// ---- wave 3 ----

const wired = (interfaces, more = '') => read(`config system interface\n${interfaces}\nend\nconfig firewall policy\nend\n${more}`);
const attached = (firewall) => new Map(firewall.links.map((link) => [link.name, link.attachment]));
const vlans = (guest, srv, parent = 'internal') => wired(`edit "internal"\nset type physical\nnext\nedit "wan2"\nnext
edit "guest"\nset interface "internal"\nset vlanid ${guest}\nnext\nedit "srv"\nset interface "${parent}"\nset vlanid ${srv}\nset description "d"\nnext`);

test('E: a link says which port and VLAN it hangs on', () => {
  const old = attached(vlans(20, 30));
  assert.deepEqual([old.get('guest').vlan, old.get('srv').vlan, old.get('internal').vlan], [20, 30, null]);
  assert.ok(old.get('srv').lines.length);
  const swapped = attached(vlans(30, 20));
  assert.notEqual(swapped.get('guest').key, old.get('guest').key);
  assert.notEqual(swapped.get('srv').key, old.get('srv').key);
  assert.notEqual(attached(vlans(20, 30, 'wan2')).get('srv').key, old.get('srv').key);
  assert.equal(attached(vlans(20, 30)).get('srv').key, old.get('srv').key);
  const key = (interfaces, more, name = 'lan') => attached(wired(interfaces, more)).get(name).key;
  const differs = (one, two) => assert.notEqual(key(...one), key(...two));
  const agg = (member, extra = '') => [`edit "lan"\nset type aggregate\nset member "${member}"\nnext\nedit "p1"\n${extra}\nnext`];
  differs(agg('p1'), agg('p2'));
  differs(agg('p1'), agg('p1', 'set status down'));
  const hard = (port) => ['edit "lan"\nset type hard-switch\nnext', `config system virtual-switch\nedit "lan"\nconfig port\nedit "${port}"\nnext\nend\nnext\nend`];
  differs(hard('p1'), hard('p2'));
  const soft = (member) => ['edit "lan"\nset type switch\nnext', `config system switch-interface\nedit "lan"\nset member "${member}"\nnext\nend`];
  differs(soft('p1'), soft('p2'));
  const link = (port) => ['edit "fl"\nset fortilink enable\nnext\nedit "lan"\nset interface "fl"\nset vlanid 5\nnext', `config switch-controller managed-switch\nedit "s1"\nconfig ports\nedit "${port}"\nset vlan "lan"\nnext\nend\nnext\nend`];
  differs(link('port1'), link('port2'));
  const vpn = (on) => [`edit "lan"\nset type tunnel\nset interface "${on}"\nnext`];
  differs(vpn('wan1'), vpn('wan2'));
});

const ecmp = ({ one = 90, two = 10, settings = 'set v4-ecmp-mode weight-based', port = '' } = {}) => read(`config system settings\n${settings}\nend
config system interface\nedit "wan1"\nset ip 203.0.113.2/29\n${port}\nnext\nedit "wan2"\nset ip 192.0.2.2/29\nnext\nend
config firewall policy\nedit 1\nset status disable\nnext\nend
config router static\nedit 1\nset gateway 203.0.113.1\nset device "wan1"\nset weight ${one}\nnext\nedit 2\nset gateway 192.0.2.1\nset device "wan2"\nset weight ${two}\nnext\nend`);

test('F: what decides how equal routes share traffic is in the tie key', () => {
  const old = ecmp().tieKey;
  assert.match(old, /^fortigate:/);
  assert.equal(ecmp().tieKey, old);
  for (const change of [{ one: 10, two: 90 }, { settings: 'set v4-ecmp-mode source-ip-based' }, { settings: 'set v4-ecmp-mode weight-based\nset ecmp-max-paths 1' }, { port: 'set weight 5' }, { port: 'set spillover-threshold 100' }]) {
    assert.notEqual(ecmp(change).tieKey, old, JSON.stringify(change));
  }
  assert.ok(ecmp({ port: 'set weight 5' }).notUnderstood.every((each) => each.scope !== 'links'));
});

test('settings that can change what happens to transit packets are not passed over', () => {
  const unread = (text) => read(config().replace('edit "port1"', `edit "port1"\n${text}`)).notUnderstood.length;
  for (const line of ['set src-check disable', 'set dedicated-to management', 'set ip-managed-by-fortiipam enable']) assert.equal(unread(line), 1, line);
  for (const line of ['set status disable', 'set tcp-session-without-syn enable', 'set default-voip-alg-mode kernel-helper-based', 'set sip-expectation enable', 'set sip-tcp-port 5070']) {
    assert.equal(read(config({ settings: line })).notUnderstood.length, 1, line);
  }
  const vip = read(config({ more: VIP.replace('set extintf', 'set portforward enable\nset extport 80\nset portmapping-type m-to-n\nset extintf'), policy: policy(base.replace('"port1"', '"wan1"').replace('"wan1"\nset srcaddr', '"port2"\nset srcaddr').replace('set dstaddr "all"', 'set dstaddr "v1"')) }));
  assert.ok(vip.dnat[0].unread.length);
  const pool = (type) => small('set nat enable\nset ippool enable\nset poolname "pool"', { more: object('firewall ippool', 'pool', `set type ${type}\nset startip 203.0.113.5\nset endip 203.0.113.5`) }).stages[0].rules[0].unread.length;
  assert.deepEqual([pool('overload'), pool('one-to-one')], [0, 1]);
  const sdwan = (rate) => read(config({ more: 'config system sdwan\nset status enable\nend' }).replace('edit "port1"', `edit "port1"\nset estimated-upstream-bandwidth ${rate}`)).steersTraffic.key;
  assert.notEqual(sdwan(10), sdwan(20));
});

test('G: no config value reaches the report or an error message', () => {
  const marker = 'S3CRETMARKER';
  const names = ['wifi-passphrase', 'pptp-password', 'eap-password', 'wifi-key', 'password', 'passwd', 'secret', 'psksecret', 'ppk-secret', 'x-invented'];
  // Everything a report can quote: texts, what is not compared, and condition labels. Keys are never shown.
  const shows = (text) => {
    try {
      const firewall = read(text);
      return JSON.stringify(firewall, (key, each) => (key === 'key' || key === 'tieKey' ? undefined : typeof each === 'bigint' ? String(each) : each));
    } catch (error) {
      if (error.name !== 'ReaderError') throw error;
      return error.message;
    }
  };
  const rows = sample.split('\n');
  // After every block opener: all the secret names, in each way a value is written.
  for (const written of [`ENC ${marker}`, `"first\n${marker}\nlast"`, marker]) {
    const added = names.map((name) => `set ${name} ${written}`);
    assert.ok(!shows(rows.flatMap((row) => (/^\s*(edit |config )/.test(row) ? [row, ...added] : [row])).join('\n')).includes(marker), written);
  }
  // Next to every line, and as other kinds of line.
  // A value on a line of its own, as a broken paste leaves it, is not taken for a keyword.
  for (const statement of [(i) => `set x-invented-${i} ${marker}`, () => `frobnicate ${marker}`, () => marker, () => `${marker} trailing`]) {
    assert.ok(!shows(rows.flatMap((row, i) => (/^(\s|config )/.test(row) ? [row, statement(i)] : [row])).join('\n')).includes(marker), statement(0));
  }
  for (const statement of [`delete ${marker}`, `move ${marker} before ${marker}`]) {
    assert.ok(!shows(sample.replace('config firewall policy', `config firewall policy\n${statement}`)).includes(marker), statement);
  }
  // And through the three report formats, once.
  const marked = sample.replace('set name "hq-rdp"', `set name "hq-rdp"\nset wifi-key ENC ${marker}`);
  assert.notEqual(marked, sample);
  const report = compareFirewalls(read(sample), read(marked));
  for (const written of [toText(report), toMarkdown(report), toJson(report)]) {
    assert.ok(written.includes('wifi-key') && !written.includes(marker), written);
  }
  assert.ok(!shows(sample.replace('edit "kiosk"', `edit "kiosk"\nset type wildcard\nset wildcard ${marker}`)).includes(marker));
});

test('H: nesting no real config has is refused', () => {
  const started = Date.now();
  assert.throws(() => read(`config x\n`.repeat(500000)), { name: 'ReaderError', message: /deep/ });
  assert.ok(Date.now() - started < 5000);
});
