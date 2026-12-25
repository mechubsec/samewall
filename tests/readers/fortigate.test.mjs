import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ReaderError, checkModel } from '../../src/model.js';
import { formatRange } from '../../src/ip.js';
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
  assert.deepEqual(firewall.learnsRoutes, { yes: false, why: '' });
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
    ['servers-updates', 'permit', 'internal2', 'wan1', '10.1.20.0/24', '198.51.100.0/24', web, 'none', 'egress-address'],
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
    'set nat46 enable', 'set reputation-minimum 3', 'config foo\nend']) {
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

