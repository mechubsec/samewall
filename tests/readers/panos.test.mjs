import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readPanos } from '../../src/readers/panos.js';
import { readConfig } from '../../src/readers/index.js';
import { compareFirewalls } from '../../src/compare.js';
import { toJson, toMarkdown, toText } from '../../src/report.js';
import { ANY4, ANY6, ReaderError, checkModel } from '../../src/model.js';
import { formatRange, formatIp, parseIp, rangeOf } from '../../src/ip.js';
import { outcomeOf } from '../../src/oracle.js';
import { firstDifference, oracleDisagreements } from '../mutate.mjs';

const office = readFileSync(new URL('../samples/office.panos.xml', import.meta.url), 'utf8');
const read = (text, options) => checkModel(readPanos(text, options));
const texts = (list) => list.ranges.map(formatRange);
const m = (...values) => values.map((value) => `<member>${value}</member>`).join('');

/** A small config: two interfaces in zones a and b, plus one in zone a2 when asked. */
function config({ rules = '', nat = '', objects = '', rulebase = '', vsys = '', network = '', system = '', root = '', zones = '', eth = '', routes = '' } = {}) {
  return `<config>${root}<devices><entry name="localhost.localdomain">
<deviceconfig><system>${system}</system></deviceconfig>
<network><interface><ethernet>
<entry name="ethernet1/1"><layer3><ip><entry name="192.0.2.1/24"/></ip></layer3></entry>
<entry name="ethernet1/2"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
${eth}</ethernet></interface>
<virtual-router><entry name="default"><interface>${m('ethernet1/1', 'ethernet1/2')}</interface><routing-table><ip><static-route>${routes}</static-route></ip></routing-table></entry></virtual-router>${network}</network>
<vsys><entry name="vsys1">
<zone><entry name="a"><network><layer3>${m('ethernet1/1')}</layer3></network></entry><entry name="b"><network><layer3>${m('ethernet1/2')}</layer3></network></entry>${zones}</zone>
${objects}
<rulebase><security><rules>${rules}</rules></security><nat><rules>${nat}</rules></nat>${rulebase}</rulebase>${vsys}
</entry></vsys></entry></devices></config>`;
}

/** A security rule; a field given in `change` replaces the default, null removes it. */
function rule(name, change = {}, extra = '') {
  const fields = { from: m('b'), to: m('a'), source: m('any'), destination: m('any'), application: m('any'), service: m('any'), action: 'allow', ...change };
  return `<entry name="${name}">${Object.entries(fields).filter(([, value]) => value !== null).map(([key, value]) => `<${key}>${value}</${key}>`).join('')}${extra}</entry>`;
}
function natRule(name, body, change = {}) {
  const fields = { from: m('b'), to: m('a'), source: m('any'), destination: m('any'), service: 'any', ...change };
  return `<entry name="${name}">${Object.entries(fields).map(([key, value]) => `<${key}>${value}</${key}>`).join('')}${body}</entry>`;
}
const object = (name, kind, value) => `<entry name="${name}"><${kind}>${value}</${kind}></entry>`;
const first = (change, extra, more = {}) => read(config({ rules: rule('r', change, extra), ...more })).stages[0].rules[0];
const clean = (firewall) => {
  assert.deepEqual(firewall.notUnderstood, []);
  assert.deepEqual(firewall.stages[0].rules.flatMap((each) => each.unread), []);
  assert.deepEqual([...firewall.dnat, ...firewall.snat].flatMap((each) => each.unread), []);
};

test('office: everything is understood, links and routes are exact', () => {
  const firewall = read(office);
  clean(firewall);
  assert.equal(firewall.name, 'office-fw');
  assert.deepEqual(firewall.links.map((link) => [link.name, link.zone, link.kind, link.addresses.map((each) => `${formatIp(each)}/${each.length}`)]), [
    ['ethernet1/1', 'untrust', 'port', ['203.0.113.2/29', '2001:db8:ffff::2/64']],
    ['ethernet1/2', 'trust', 'port', ['10.1.10.1/24', '2001:db8:1:10::1/64']],
    ['ethernet1/3', 'dmz', 'port', ['10.1.20.1/24']],
    ['ethernet1/4', 'guest', 'port', ['10.1.30.1/24']],
    ['tunnel.1', 'vpn', 'tunnel', []],
  ]);
  assert.deepEqual(firewall.routes.map((route) => [formatRange(rangeOf(route.prefix)), route.out, route.nextHop]), [
    ['0.0.0.0/0', 'ethernet1/1', '203.0.113.1'],
    ['10.9.0.0/16', 'tunnel.1', null],
    ['::/0', 'ethernet1/1', '2001:db8:ffff::1'],
  ]);
  assert.equal(firewall.learnsRoutes.yes, false);
  assert.equal(firewall.steersTraffic.yes, false);
});

test('office: the fifteen rules', () => {
  const service = ({ protocol, destinationPorts, icmp }) => (protocol === 'any' ? 'any' : icmp ? `icmp ${icmp.type}` : `${protocol === 6 ? 'tcp' : 'udp'} ${destinationPorts[0]}`);
  const any = ['0.0.0.0/0', '::/0'];
  const users = ['10.1.10.0/24'];
  const [u, s, g, v, o] = ['ethernet1/2', 'ethernet1/3', 'ethernet1/4', 'tunnel.1', 'ethernet1/1'];
  assert.deepEqual(read(office).stages[0].rules.map((each) => [each.name, each.in.join(), each.out.join(), texts(each.match.source), texts(each.match.destination), each.match.services.terms.map(service).join(), each.action]), [
    ['block-kiosk', u, [o, s, g, v].join(), ['10.1.10.200'], any, 'any', 'drop'],
    ['users-web', u, o, users, any, 'tcp 80,tcp 443,udp 443', 'permit'],
    ['users-dns-ntp', u, o, users, any, 'tcp 53,udp 53,udp 123', 'permit'],
    ['users-ping', u, o, users, any, 'icmp 8', 'permit'],
    ['users-app', u, s, users, ['10.1.20.10'], 'tcp 22,tcp 443', 'permit'],
    ['users-files', u, s, users, ['10.1.20.20'], 'tcp 445', 'permit'],
    ['users-hq', u, v, users, ['10.9.0.0/16'], 'any', 'permit'],
    ['users-v6-web', u, o, ['2001:db8:1:10::/64'], any, 'tcp 443', 'permit'],
    ['servers-updates', s, o, ['10.1.20.16/28'], ['198.51.100.0/24'], 'tcp 443', 'permit'],
    ['guest-web', g, o, ['10.1.30.0/24'], any, 'tcp 80,tcp 443,tcp 53,udp 53', 'permit'],
    ['web-in', o, s, any, ['203.0.113.3'], 'tcp 443', 'permit'],
    ['admin-in', o, s, ['198.51.100.128/26'], ['203.0.113.3'], 'tcp 8443', 'permit'],
    ['partner-ssh', o, s, ['198.51.100.128/26'], ['203.0.113.4'], 'tcp 22', 'permit'],
    ['hq-app', v, s, ['10.9.0.0/16'], ['10.1.20.10'], 'tcp 443', 'permit'],
    ['hq-rdp', v, u, ['10.9.5.0/24'], ['10.1.10.50-10.1.10.80'], 'tcp 3389', 'permit'],
  ]);
  for (const each of read(office).stages[0].rules) assert.equal(each.match.destinationView, 'original');
  assert.deepEqual(read(office).stages[0].otherwise.map((each) => [each.in === 'any' ? 'any' : each.in.join(), each.action]), [
    [o, 'permit'], [u, 'permit'], [s, 'permit'], [g, 'permit'], [v, 'permit'], ['any', 'drop'],
  ]);
});

test('office: every NAT rule is in both lists, in order', () => {
  const firewall = read(office);
  const names = ['web-in', 'admin-in', 'partner-in', 'file-out', 'internet-pat'];
  assert.deepEqual(firewall.dnat.map((each) => each.name), names);
  assert.deepEqual(firewall.snat.map((each) => each.name), names);
  const moved = firewall.dnat.map((each) => [
    each.map.map((piece) => `${formatIp({ family: 4, value: piece.low })}>${formatIp({ family: 4, value: piece.toLow })}`).join(),
    each.ports.map((piece) => `${piece.low}>${piece.toLow}`).join(),
  ]);
  assert.deepEqual(moved, [['203.0.113.3>10.1.20.10', '443>443'], ['203.0.113.3>10.1.20.10', '8443>22'], ['203.0.113.4>10.1.20.20', ''], ['', ''], ['', '']]);
  assert.deepEqual(firewall.dnat[0].in, ['ethernet1/1']);
  assert.deepEqual(firewall.dnat[0].originalOut, ['ethernet1/1']);
  assert.deepEqual(firewall.snat.map((each) => each.to.kind), ['none', 'none', 'none', 'mapped', 'egress-address']);
  assert.equal(firewall.snat[3].to.map[0].toLow, 0xcb007104n);
  assert.equal(firewall.snat[4].outView, 'original');
});

test('the same text with a BOM, CRLF, a CLI prompt or an API wrapper reads the same', () => {
  const expected = read(office).stages[0].rules.length;
  const body = office.replace('<?xml version="1.0"?>\n', '');
  for (const text of [`\uFEFF${office}`, office.replaceAll('\n', '\r\n'), `admin@office-fw> show config running\n${body}\nadmin@office-fw> `, `<response status="success"><result>${body}</result></response>`]) {
    assert.equal(read(text).stages[0].rules.length, expected);
  }
  assert.deepEqual(read(office.replaceAll('\n', '\r\n')).stages[0].rules[0].lines, read(office).stages[0].rules[0].lines);
  assert.equal(office.split('\n')[read(office).stages[0].rules[0].lines[0] - 1].trim(), '<entry name="block-kiosk">');
});

test('the wrong thing is refused with a ReaderError', () => {
  const bad = [
    '', 'Dec 24 10:00:00 fw sshd[1]: session opened', '<html><body></body></html>', '<config/>', office.slice(0, office.length / 2),
    office.replace('</zone>', '</zones>'), `<!DOCTYPE config [<!ENTITY a "b">]>${office}`, office.replace('office-fw', '&bogus;'),
    office.replace('<vsys>', 'junk <vsys>'), office.replace('</rulebase>', '</rulebase><rulebase/>'), `${office}<config/>`, '<config><devices><entry name="x"><device-group/></entry></devices></config>',
    '<policy><panorama/></policy>', `<config>${'<a>'.repeat(5000)}${'</a>'.repeat(5000)}</config>`,
  ];
  for (const text of bad) assert.throws(() => readPanos(text), ReaderError, text.slice(0, 60));
});

test('XML: entities, comments, CDATA and self-closing tags', () => {
  const firewall = read(config({ rules: `<!-- <entry name="no"/> -->${rule('a &amp; &lt;b&gt; &#65;&#x42;', { action: '<![CDATA[allow]]>' })}` }));
  assert.deepEqual(firewall.stages[0].rules.map((each) => [each.name, each.action]), [['a & <b> AB', 'permit']]);
});

test('several vsys need a choice', () => {
  const two = config().replace('</entry></vsys>', '</entry><entry name="vsys2"/></vsys>');
  assert.throws(() => readPanos(two), (error) => error instanceof ReaderError && error.contexts.join() === 'vsys1,vsys2');
  assert.equal(read(two, { context: 'vsys1' }).links.length, 2);
  assert.throws(() => readPanos(two, { context: 'vsys9' }), ReaderError);
});

test('several virtual routers need a choice', () => {
  const two = config().replace(m('ethernet1/1', 'ethernet1/2'), m('ethernet1/1')).replace('</virtual-router>', `<entry name="other"><interface>${m('ethernet1/2')}</interface></entry></virtual-router>`);
  assert.throws(() => readPanos(two), (error) => error.contexts.join() === 'vsys1/default,vsys1/other');
  assert.deepEqual(read(two, { context: 'vsys1/other' }).links.map((link) => link.name), ['ethernet1/2']);
});

test('default rules and their overrides', () => {
  const override = (name, action) => `<default-security-rules><rules><entry name="${name}"><action>${action}</action></entry></rules></default-security-rules>`;
  const firewall = read(config({ rulebase: override('intrazone-default', 'deny').replace('</rules>', '<entry name="interzone-default"><action>allow</action></entry></rules>') }));
  assert.deepEqual(firewall.stages[0].otherwise.map((each) => each.action), ['drop', 'drop', 'permit']);
});

test('an interface without a zone passes nothing', () => {
  const firewall = read(config({ rules: rule('r', { from: m('any'), to: m('any') }), eth: '<entry name="ethernet1/3"><layer3><ip><entry name="10.0.3.1/24"/></ip></layer3></entry>' })
    .replace(m('ethernet1/1', 'ethernet1/2'), m('ethernet1/1', 'ethernet1/2', 'ethernet1/3'))
    .replace('<zone>', `<import><network><interface>${m('ethernet1/1', 'ethernet1/2', 'ethernet1/3')}</interface></network></import><zone>`));
  assert.deepEqual(firewall.stages[0].rules[0].in, ['ethernet1/1', 'ethernet1/2']);
  assert.deepEqual(firewall.stages[0].otherwise.slice(0, 2), [{ in: ['ethernet1/3'], out: 'any', action: 'drop' }, { in: 'any', out: ['ethernet1/3'], action: 'drop' }]);
});

test('rule-type intrazone and interzone', () => {
  const both = { from: m('a', 'b'), to: m('a', 'b') };
  const rules = (change, type) => read(config({ rules: rule('r', change, `<rule-type>${type}</rule-type>`) })).stages[0].rules.map((each) => [each.name, each.in.join(), each.out.join()]);
  assert.deepEqual(rules(both, 'universal'), [['r', 'ethernet1/1,ethernet1/2', 'ethernet1/1,ethernet1/2']]);
  assert.deepEqual(rules(both, 'intrazone'), [['r [a]', 'ethernet1/1', 'ethernet1/1'], ['r [b]', 'ethernet1/2', 'ethernet1/2']]);
  assert.deepEqual(rules(both, 'interzone'), [['r [a]', 'ethernet1/1', 'ethernet1/2'], ['r [b]', 'ethernet1/2', 'ethernet1/1']]);
});

test('actions, disabled rules and negation', () => {
  for (const action of ['deny', 'drop', 'reset-client', 'reset-server', 'reset-both']) assert.equal(first({ action }).action, 'drop');
  assert.equal(read(config({ rules: rule('r', {}, '<disabled>yes</disabled>') })).stages[0].rules.length, 0);
  const negated = first({ source: m('10.0.0.5'), destination: m('192.0.2.0/24') }, '<negate-source>yes</negate-source><negate-destination>yes</negate-destination>');
  assert.equal(negated.match.source.negated, true);
  assert.equal(negated.match.destination.negated, true);
  assert.deepEqual(negated.unread, []);
});

test('literals, groups, FQDN, wildcard, regions, feeds and dynamic groups', () => {
  const objects = `<address>${object('site', 'fqdn', 'Updates.Example.com')}${object('wild', 'ip-wildcard', '10.0.0.1/0.0.255.0')}${object('one', 'ip-netmask', '10.0.0.9')}<entry name="tagged"><ip-netmask>10.0.0.7</ip-netmask><tag>${m('web')}</tag></entry></address>
<address-group><entry name="group"><static>${m('one', 'site', 'inner')}</static></entry><entry name="inner"><static>${m('10.0.1.0/24')}</static></entry><entry name="live"><dynamic><filter>'web'</filter></dynamic></entry></address-group>
<external-list><entry name="feed"><type><ip><url>https://feeds.example.com/a</url></ip></type></entry></external-list>`;
  const match = first({ source: m('group'), destination: m('wild', 'US', 'feed', 'live') }, '', { objects }).match;
  assert.deepEqual(texts(match.source), ['10.0.0.9', '10.0.1.0/24']);
  assert.deepEqual(match.source.conditions.map(({ key, shared, assumption }) => [key, shared, assumption]), [['fqdn:updates.example.com', true, true]]);
  const keys = match.destination.conditions.map((each) => each.key);
  assert.equal(keys.length, 4);
  assert.match(keys[0], /^panos:wildcard:10\.0\.0\.1\/0\.0\.255\.0/);
  assert.equal(keys[1], 'panos:geography:US');
  assert.match(keys[2], /^panos:feed:.*feeds\.example\.com/);
  assert.match(keys[3], /^panos:dynamic-group:'web'.*10\.0\.0\.7/);
});

test('an undefined name is unread, never an empty match, and is not shared', () => {
  for (const change of [{ source: m('nothing') }, { destination: m('nothing') }, { service: m('nothing') }, { from: m('nozone') }]) {
    const [unread] = first(change).unread;
    assert.equal(unread.shared, false);
  }
  assert.equal(first({ source: m('g') }, '', { objects: '<address-group><entry name="g"><static><member>gone</member></static></entry></address-group>' }).unread.length, 1);
});

test('__proto__, constructor and markup are just names', () => {
  const objects = `<address>${object('__proto__', 'ip-netmask', '10.0.0.5')}${object('constructor', 'ip-netmask', '10.0.0.6')}</address>`;
  const each = first({ source: m('__proto__', 'constructor') }, '', { objects });
  assert.deepEqual(texts(each.match.source), ['10.0.0.5', '10.0.0.6']);
  assert.equal(first({ source: m('toString') }).unread.length, 1);
  assert.equal(read(config({ rules: rule('&lt;img src=x&gt;|@everyone') })).stages[0].rules[0].name, '<img src=x>|@everyone');
});

test('services: objects, groups, predefined, and any', () => {
  const objects = `<service><entry name="s"><protocol><udp><port>500,1000-1002</port><source-port>5000</source-port></udp></protocol></entry></service><service-group><entry name="g"><members>${m('s', 'service-http', 'service-https')}</members></entry></service-group>`;
  assert.deepEqual(first({ service: m('g') }, '', { objects }).match.services.terms.map((term) => [term.protocol, term.sourcePorts, term.destinationPorts]), [
    [17, [5000, 5000], [500, 500]], [17, [5000, 5000], [1000, 1002]], [6, null, [80, 80]], [6, null, [8080, 8080]], [6, null, [443, 443]],
  ]);
  assert.equal(first().match.services.terms[0].protocol, 'any');
});

test('applications and application-default', () => {
  const objects = `<application-group><entry name="apps"><members>${m('ssl', 'mine')}</members></entry></application-group><application><entry name="mine"><default><port>${m('tcp/1234')}</port></default></entry></application>`;
  const plain = first({ application: m('apps') }, '', { objects }).match;
  assert.deepEqual(plain.conditions.map((list) => list.map((each) => [each.key.split(':<')[0], each.shared])), [[['app:https', true], ['panos:custom-app', true]]]);
  const byDefault = first({ application: m('ssl'), service: m('application-default') }).match;
  assert.deepEqual(byDefault.conditions.map((list) => list.map((each) => [each.key, each.shared])), [[['app:https', true]], [['panos:application-default:app:https', true]]]);
  assert.equal(first({ service: m('application-default') }).match.conditions[0][0].shared, true);
  const custom = (port) => first({ application: m('mine'), service: m('application-default') }, '', { objects: `<application><entry name="mine"><default><port>${m(port)}</port></default></entry></application>` }).match.conditions[1][0].key;
  assert.notEqual(custom('tcp/1'), custom('tcp/2'));
  const anyApp = (port) => first({ service: m('application-default') }, '', { objects: `<application><entry name="mine"><default><port>${m(port)}</port></default></entry></application>` }).match.conditions[0][0].key;
  assert.notEqual(anyApp('tcp/1'), anyApp('tcp/2'));
  const ping = first({ application: m('ping'), service: m('any') }).match;
  assert.deepEqual(ping.services.terms, [{ protocol: 1, sourcePorts: null, destinationPorts: null, icmp: { type: 8, code: null } }]);
  assert.deepEqual(ping.conditions, []);
  assert.deepEqual(first({ application: m('ping'), service: m('service-http') }).match.services.terms, []);
});

test('user, category, HIP and schedule only narrow', () => {
  const objects = '<schedule><entry name="work"><schedule-type><recurring><weekly><monday><member>09:00-17:00</member></monday></weekly></recurring></schedule-type></entry></schedule>';
  const hip = '<profiles><hip-profiles><entry name="patched"><match>"o"</match></entry></hip-profiles></profiles>';
  const each = first({}, `<source-user>${m('corp\\staff')}</source-user><category>${m('gambling')}</category><source-hip>${m('patched')}</source-hip><schedule>work</schedule>`, { objects: objects + hip });
  assert.deepEqual(each.unread, []);
  const keys = each.match.conditions.map((list) => list[0].key);
  assert.equal(keys[0], 'panos:user:corp\\staff');
  assert.equal(keys[1], 'panos:url-category:gambling');
  assert.match(keys[2], /^panos:source-hip:patched/);
  assert.deepEqual([keys[3], each.match.conditions[3][0].assumption], ['schedule:weekly monday=09:00-17:00', true]);
});

test('Panorama rules: pre, local, post, with unique names', () => {
  const book = (name, ...names) => `<${name}><security><rules>${names.map((each) => rule(each)).join('')}</rules></security></${name}>`;
  const firewall = read(config({ rules: rule('same') + rule('local'), root: `<panorama>${book('pre-rulebase', 'same')}${book('post-rulebase', 'same', 'last')}</panorama>`, system: '<panorama><local-panorama><panorama-server>192.0.2.9</panorama-server></local-panorama></panorama>' }));
  assert.deepEqual(firewall.stages[0].rules.map((each) => each.name), ['same (pre)', 'same (local)', 'local', 'same (post)', 'last']);
  assert.deepEqual(firewall.notUnderstood, []);
});

test('a disabled or empty rulebase of another kind does not block', () => {
  assert.deepEqual(read(config({ rulebase: '<application-override/><authentication><rules/></authentication>' })).notUnderstood, []);
});

test('a Panorama server without pushed rules is never complete', () => {
  const firewall = read(config({ rules: rule('local'), system: '<panorama><local-panorama><panorama-server>192.0.2.9</panorama-server></local-panorama></panorama>' }));
  assert.deepEqual(firewall.notUnderstood.map((each) => [each.scope, each.shared]), [['policy', false]]);
  assert.match(firewall.notUnderstood[0].text, /merged/);
});

test('an invented statement in a rule fills unread; its key follows everything the rule names', () => {
  const key = (address, extra = '<frobnicate>yes</frobnicate>') => first({ source: m('h') }, extra, { objects: `<address>${object('h', 'ip-netmask', address)}</address>` }).unread[0];
  assert.equal(key('10.0.0.5').shared, true);
  assert.equal(key('10.0.0.5').key, key('10.0.0.5').key);
  assert.notEqual(key('10.0.0.5').key, key('10.0.0.6').key);
  assert.notEqual(key('10.0.0.5').key, key('10.0.0.5', '<frobnicate>no</frobnicate>').key);
  for (const extra of ['<negate-source>maybe</negate-source>', '<rule-type>sideways</rule-type>']) assert.equal(first({}, extra).unread.length, 1);
  assert.equal(first({ action: 'tickle' }).unread.length, 1);
  assert.ok(first({ source: null }).unread.length > 0);
  assert.equal(first({ source: `${m('any')}<frob/>` }).unread.length, 1);
});

test('an invented statement outside rules marks the user of the object or fills notUnderstood', () => {
  const objects = '<address><entry name="h"><ip-netmask>10.0.0.5</ip-netmask><frob/></entry></address><service><entry name="s"><protocol><tcp><port>1</port><frob/></tcp></protocol></entry></service>';
  assert.equal(first({ source: m('h') }, '', { objects }).unread.length, 1);
  assert.equal(first({ service: m('s') }, '', { objects }).unread.length, 1);
  const scopes = (change) => read(config(change)).notUnderstood.map((each) => each.scope);
  assert.deepEqual(scopes({ eth: '<entry name="ethernet1/9"><layer2/></entry>' }), []);
  assert.deepEqual(scopes({ routes: '<entry name="x"><destination>10.9.0.0/16</destination><interface>ethernet1/1</interface><frob/></entry>' }), ['routes']);
  assert.deepEqual(scopes({ network: '<frob/>' }), ['policy']);
  assert.deepEqual(scopes({ vsys: '<frob/>' }), ['policy']);
  assert.deepEqual(scopes({ rulebase: '<application-override><rules><entry name="o"/></rules></application-override>' }), ['policy']);
  assert.deepEqual(scopes({ zones: '<entry name="z"><network><virtual-wire><member>ethernet1/7</member></virtual-wire></network></entry>' }), ['links']);
  assert.deepEqual(read(config().replace('<ip><entry name="10.0.0.1/24"/></ip>', '<ip><entry name="10.0.0.1/24"/></ip><frob/>')).notUnderstood.map((each) => each.scope), ['links']);
});

test('steering and learned routes', () => {
  const pbf = read(config({ rulebase: '<pbf><rules><entry name="p"><action><discard/></action></entry></rules></pbf>' }));
  assert.equal(pbf.steersTraffic.yes, true);
  assert.notEqual(pbf.steersTraffic.key, '');
  assert.equal(read(config().replace('<routing-table>', '<protocol><bgp><enable>yes</enable></bgp></protocol><routing-table>')).learnsRoutes.yes, true);
  assert.equal(read(config().replace('<ip><entry name="192.0.2.1/24"/></ip>', '<dhcp-client><enable>yes</enable></dhcp-client>')).learnsRoutes.yes, true);
});

test('NAT: bi-directional static adds the reverse rule', () => {
  const firewall = read(config({ nat: natRule('bi', '<source-translation><static-ip><translated-address>192.0.2.10</translated-address><bi-directional>yes</bi-directional></static-ip></source-translation>', { source: m('10.0.0.10') }) }));
  clean(firewall);
  assert.deepEqual(firewall.dnat.map((each) => [each.name, each.in, each.originalOut, each.map.length]), [['bi', ['ethernet1/2'], ['ethernet1/1'], 0], ['bi (reverse)', 'any', ['ethernet1/1'], 1]]);
  assert.deepEqual(texts(firewall.dnat[1].match.destination), ['192.0.2.10']);
  assert.equal(firewall.dnat[1].map[0].toLow, 0x0a00000an);
  assert.deepEqual(firewall.snat.map((each) => each.to.kind), ['mapped', 'none']);
});

test('NAT: pools', () => {
  const to = (body) => read(config({ nat: natRule('n', body) })).snat[0].to;
  const pool = to(`<source-translation><dynamic-ip-and-port><translated-address>${m('192.0.2.20-192.0.2.21')}</translated-address></dynamic-ip-and-port></source-translation>`);
  assert.deepEqual([pool.kind, pool.ranges.map(formatRange), pool.keepsPort], ['pool', ['192.0.2.20/31'], false]);
  assert.equal(to(`<source-translation><dynamic-ip><translated-address>${m('192.0.2.30')}</translated-address></dynamic-ip></source-translation>`).keepsPort, true);
});

test('NAT: interface address is the egress address only when the destination is not translated', () => {
  const pat = '<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation>';
  const dst = '<destination-translation><translated-address>10.0.0.9</translated-address></destination-translation>';
  assert.equal(read(config({ nat: natRule('n', pat) })).snat[0].to.kind, 'egress-address');
  const both = read(config({ nat: natRule('n', pat + dst, { destination: m('192.0.2.9') }) })).snat[0].to;
  assert.deepEqual([both.kind, both.ranges.map(formatRange)], ['pool', ['192.0.2.1']]);
});

test('NAT that cannot be expressed is unread and blocks same', () => {
  for (const body of ['<dynamic-destination-translation/>', '<frob/>', '<destination-translation><translated-address>192.0.2.9</translated-address></destination-translation>', '<nat-type>nat64</nat-type>']) {
    const firewall = read(config({ nat: natRule('n', body) }));
    assert.equal(firewall.dnat[0].unread.length, 1, body);
    assert.equal(firewall.snat[0].unread.length, 1, body);
    assert.deepEqual(firewall.notUnderstood.map((each) => each.scope), ['nat'], body);
  }
});

test('any covers both families; security profiles are listed as not compared', () => {
  const firewall = read(config({ rules: rule('r', {}, '<profile-setting><group><member>g</member></group></profile-setting>') }));
  assert.deepEqual(firewall.stages[0].rules[0].match.source.ranges, [ANY4, ANY6]);
  assert.deepEqual(firewall.notCompared.map((each) => each.what), ['security profiles on rule r']);
});

test('a management profile on an interface is listed as traffic to the firewall itself', () => {
  const eth = '<entry name="ethernet1/3"><layer3><interface-management-profile>mgmt</interface-management-profile></layer3></entry>';
  const zones = `<entry name="c"><network><layer3>${m('ethernet1/3')}</layer3></network></entry>`;
  assert.deepEqual(read(config({ eth, zones })).notCompared.map((each) => [each.what, each.lines.length]),
    [['traffic to the firewall itself (interface-management-profile)', 1]]);
});

// ---------------------------------------------------------------- review round 1

const zoned = (settings, extra, more = {}) => read(config({ rules: rule('r', {}, extra), ...more }).replace('<entry name="b"><network>', `<entry name="b">${settings}<network>`)).stages[0].rules[0];

test('C1: zone user and device identification settings are part of user and device conditions', () => {
  const settings = ['', '<enable-user-identification>yes</enable-user-identification>', '<user-acl><include-list><member>10.0.0.0/24</member></include-list></user-acl>', '<enable-device-identification>yes</enable-device-identification>', '<device-acl><exclude-list><member>10.0.0.1</member></exclude-list></device-acl>'];
  for (const extra of [`<source-user>${m('bob')}</source-user>`, `<source-device>${m('phone')}</source-device>`]) {
    const keys = settings.map((each) => zoned(each, extra).match.conditions[0][0].key);
    assert.equal(new Set(keys).size, settings.length);
  }
});

test('C3: an unread key holds the HIP objects behind a profile', () => {
  const key = (os) => first({}, `<frob/><source-hip>${m('h')}</source-hip>`, { objects: `<profiles><hip-profiles><entry name="h"><match>"obj"</match></entry></hip-profiles><hip-objects><entry name="obj"><os>${os}</os></entry></hip-objects></profiles>` }).unread[0].key;
  assert.notEqual(key('linux'), key('windows'));
  assert.equal(first({}, `<source-hip>${m('gone')}</source-hip>`).unread[0].shared, false);
});

test('C4: keys hold the interface addresses, also through an address object', () => {
  const pat = '<frob/><source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation>';
  const text = config({ nat: natRule('n', pat), objects: `<address>${object('own', 'ip-netmask', '192.0.2.2/24')}</address>` });
  const key = (changed) => read(changed).notUnderstood[0].key;
  assert.notEqual(key(text), key(text.replace('192.0.2.1/24', '192.0.2.5/24')));
  const named = text.replace('192.0.2.1/24', 'own');
  assert.notEqual(key(named), key(named.replace('192.0.2.2/24', '192.0.2.5/24')));
});

test('C2: each DoS rule is listed with its lines', () => {
  const firewall = read(config({ rulebase: '<dos><rules><entry name="d1"><action><deny/></action></entry><entry name="d2"/></rules></dos>' }));
  assert.deepEqual(firewall.notCompared.map((each) => [each.what, each.lines.length]), [['DoS rule d1', 2], ['DoS rule d2', 2]]);
});

test('I1: ECMP matters only when equal-cost routes tie', () => {
  const route = (name, to, via) => `<entry name="${name}"><destination>${to}</destination><interface>${via}</interface></entry>`;
  const tie = route('x', '10.9.0.0/16', 'ethernet1/1') + route('y', '10.9.0.0/16', 'ethernet1/2');
  const found = (routes, ecmp) => read(config({ routes }).replace('<routing-table>', `<ecmp><enable>${ecmp}</enable></ecmp><routing-table>`)).notUnderstood;
  assert.deepEqual(found(tie, 'yes').map((each) => each.scope), ['routes']);
  assert.deepEqual(found(tie, 'no'), []);
  assert.deepEqual(found(route('x', '10.9.0.0/16', 'ethernet1/1'), 'yes'), []);
});

test('I2: repeated, unnamed and stray entries are never skipped', () => {
  for (const change of [{ rules: `${rule('r')}<entry><action>deny</action></entry>` }, { rules: `${rule('r')}<entyr/>` }, { rules: rule('r') + rule('r') },
    { zones: '<bogus/>' }, { zones: '<entry name="a"/>' }, { objects: `<address>${object('k', 'ip-netmask', '10.0.0.1')}${object('k', 'ip-netmask', '10.0.0.2')}</address>` }]) {
    assert.throws(() => readPanos(config(change)), ReaderError, JSON.stringify(change));
  }
  for (const change of [{ rules: '<entyr/>' }, { nat: '<entyr/>' }, { routes: '<entyr/>' }, { rulebase: '<pbf><rules><entyr/></rules></pbf>' }]) {
    assert.equal(read(config(change)).notUnderstood.length, 1, JSON.stringify(change));
  }
});

test('I3: user conditions hold the group definitions', () => {
  for (const section of ['group-mapping', 'local-user-database']) {
    const key = (filter) => first({}, `<source-user>${m('staff')}</source-user>`, { vsys: `<${section}><entry name="g"><filter>${filter}</filter></entry></${section}>` }).match.conditions[0][0].key;
    assert.notEqual(key('a'), key('b'));
  }
});

test('I4: a schedule that covers the whole week is no condition', () => {
  const when = (body) => first({}, '<schedule>s</schedule>', { objects: `<schedule><entry name="s"><schedule-type><recurring>${body}</recurring></schedule-type></entry></schedule>` });
  const days = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];
  for (const body of [`<daily>${m('00:00-23:59')}</daily>`, `<daily>${m('12:00-23:59', '00:00-11:59')}</daily>`, `<weekly>${days.map((day) => `<${day}>${m('00:00-23:59')}</${day}>`).join('')}</weekly>`]) {
    assert.deepEqual([when(body).match.conditions, when(body).unread], [[], []]);
  }
  assert.equal(when(`<daily>${m('00:00-23:58')}</daily>`).match.conditions.length, 1);
  assert.equal(when(`<weekly>${days.slice(1).map((day) => `<${day}>${m('00:00-23:59')}</${day}>`).join('')}</weekly>`).match.conditions.length, 1);
});

test('shared keys follow references: feeds, categories, filters, steering', () => {
  const changes = (build) => assert.notEqual(build('1'), build('2'));
  changes((v) => first({ destination: m('f') }, '', { objects: `<external-list><entry name="f"><type><ip><certificate-profile>c</certificate-profile></ip></type></entry></external-list><certificate-profile><entry name="c"><v>${v}</v></entry></certificate-profile>` }).match.destination.conditions[0].key);
  changes((v) => first({ application: m('flt') }, '', { objects: `<application-filter><entry name="flt"><category>${m('x')}</category></entry></application-filter><application><entry name="mine"><v>${v}</v></entry></application>` }).match.conditions[0][0].key);
  changes((v) => read(config({ rulebase: '<pbf><rules><entry name="p"><action><forward><monitor><profile>mon</profile></monitor></forward></action></entry></rules></pbf>', network: `<profiles><monitor-profile><entry name="mon"><v>${v}</v></entry></monitor-profile></profiles>` })).steersTraffic.key);
});

test('minor findings', () => {
  const unread = (change, extra, more) => first(change, extra, more).unread;
  assert.ok(unread({ application: '' }).length);
  assert.ok(unread({ application: m('any', 'ssl') }).length);
  assert.ok(unread({ service: m('any', 'service-http') }).length);
  assert.ok(unread({}, `<source-user>${m('any', 'bob')}</source-user>`).length);
  assert.equal(unread({ source: m('HQ') })[0].shared, false);
  assert.equal(unread({ source: m('panw-nonsense') })[0].shared, false);
  assert.ok(unread({ source: m('k') }, '', { objects: `<address-group><entry name="k"><static>${m('10.0.0.1')}</static></entry></address-group>`, root: `<shared><address>${object('k', 'ip-netmask', '10.0.0.2')}</address></shared>` }).length);
  const port = read(config({ nat: natRule('n', '<destination-translation><translated-address>10.0.0.9</translated-address><translated-port>abc</translated-port></destination-translation>', { destination: m('192.0.2.9') }) }));
  assert.ok(port.dnat[0].unread.some((each) => each.text === 'translated-port …'));
  assert.deepEqual(read(config({ routes: '<entry name="x"><destination>10.9.0.0/16</destination><interface>ethernet1/1</interface><metric>x</metric></entry>' })).notUnderstood.map((each) => each.scope), ['routes']);
  const bi = '<source-translation><static-ip><translated-address>192.0.2.10</translated-address><bi-directional>yes</bi-directional></static-ip></source-translation>';
  assert.equal(read(config({ nat: natRule('x', bi, { source: m('10.0.0.10') }) + natRule('x (reverse)', '') })).dnat.length, 3);
  assert.equal(read(config({ rules: rule('x', { from: m('a', 'b') }, '<rule-type>intrazone</rule-type>') + rule('x [a]') })).stages[0].rules.length, 3);
  assert.deepEqual(read(config({ root: `<shared><rulebase><security><rules>${rule('s')}</rules></security></rulebase></shared>` })).notUnderstood.map((each) => each.scope), ['policy']);
  assert.ok(read(config({ eth: '<entry name="ethernet1/3"><layer3><units><entry name="ethernet1/3.5"><tag>5</tag></entry></units></layer3></entry>', zones: '<entry name="c"><network><layer3><member>ethernet1/3.5</member></layer3></network></entry>' })).notCompared.some((each) => each.what === 'VLAN tag of ethernet1/3.5'));
  assert.equal(read(config({ network: '<tunnel><global-protect-satellite><entry name="s"/></global-protect-satellite></tunnel>' })).learnsRoutes.yes, true);
  const v6route = '<virtual-router><entry name="default"><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface><routing-table><ipv6><static-route><entry name="v6"><destination>2001:db8::/32</destination><interface>ethernet1/1</interface></entry></static-route></ipv6></routing-table></entry></virtual-router>';
  const negated = config({ rules: rule('r', { source: m('10.0.0.1') }, '<negate-source>yes</negate-source>') }).replace(/<virtual-router>.*<\/virtual-router>/, v6route);
  assert.equal(read(negated).stages[0].rules[0].unread.length, 1);
});

test('office packets: one hit and one near miss per rule, and the note 2 drop', () => {
  const firewall = read(office);
  const ids = new Map(firewall.links.map((link, id) => [link.name, id]));
  const [outside, users, servers, guest, vpn] = [0, 1, 2, 3, 4];
  const run = (ingress, source, destination, protocol, destinationPort) => {
    const from = parseIp(source);
    const packet = { ingress, egress: 0, family: from.family, protocol, source: from.value, sourcePort: protocol === 1 ? 0 : 40000, destination: parseIp(destination).value, destinationPort, conditions: new Map() };
    const { outcome, rule: by } = outcomeOf(firewall, 'left', ids, packet);
    const to = outcome.kind === 'forward' ? formatIp({ family: from.family, value: packet.destination + outcome.destination.offset }) : '';
    return outcome.kind === 'forward' ? [by, outcome.egress, to, packet.destinationPort + outcome.destination.portOffset, outcome.source] : [by, outcome.kind];
  };
  const nat = '203.0.113.2';
  const u = (destination, protocol, port, source = '10.1.10.5') => run(users, source, destination, protocol, port);
  const out = (source, destination, port, protocol = 6) => run(outside, source, destination, protocol, port);
  const h = (source, destination, port) => run(vpn, source, destination, 6, port);
  const cases = [
    [u('192.0.2.7', 6, 443, '10.1.10.200'), ['block-kiosk', 'drop']], [u('192.0.2.7', 6, 443, '10.1.10.201'), ['users-web', outside, '192.0.2.7', 443, nat]],
    [u('192.0.2.7', 17, 443), ['users-web', outside, '192.0.2.7', 443, nat]], [u('192.0.2.7', 6, 8081), [null, 'drop']],
    [u('192.0.2.7', 17, 123), ['users-dns-ntp', outside, '192.0.2.7', 123, nat]], [u('192.0.2.7', 17, 124), [null, 'drop']],
    [u('192.0.2.7', 1, 8 * 256), ['users-ping', outside, '192.0.2.7', 2048, nat]], [u('192.0.2.7', 1, 0), [null, 'drop']],
    [u('10.1.20.10', 6, 22), ['users-app', servers, '10.1.20.10', 22, '']], [u('10.1.20.10', 6, 80), [null, 'drop']],
    [u('10.1.20.20', 6, 445), ['users-files', servers, '10.1.20.20', 445, '']], [u('10.1.20.20', 6, 446), [null, 'drop']],
    [u('10.9.1.1', 6, 9999), ['users-hq', vpn, '10.9.1.1', 9999, '']], [u('10.10.0.1', 6, 9999), [null, 'drop']],
    [run(users, '2001:db8:1:10::5', '2001:db8:5::1', 6, 443), ['users-v6-web', outside, '2001:db8:5::1', 443, '']], [run(users, '2001:db8:1:10::5', '2001:db8:5::1', 6, 80), [null, 'drop']],
    [run(servers, '10.1.20.30', '198.51.100.9', 6, 443), ['servers-updates', outside, '198.51.100.9', 443, nat]], [run(servers, '10.1.20.30', '192.0.2.9', 6, 443), [null, 'drop']],
    [run(servers, '10.1.20.10', '198.51.100.9', 6, 443), [null, 'drop']],
    [run(guest, '10.1.30.5', '192.0.2.7', 17, 53), ['guest-web', outside, '192.0.2.7', 53, nat]], [run(guest, '10.1.30.5', '192.0.2.7', 17, 443), [null, 'drop']],
    [out('192.0.2.50', '203.0.113.3', 443), ['web-in', servers, '10.1.20.10', 443, '']], [out('192.0.2.50', '203.0.113.3', 444), [null, 'same-link']],
    [out('198.51.100.130', '203.0.113.3', 8443), ['admin-in', servers, '10.1.20.10', 22, '']], [out('198.51.100.127', '203.0.113.3', 8443), [null, 'drop']],
    [out('198.51.100.130', '203.0.113.4', 22), ['partner-ssh', servers, '10.1.20.20', 22, '']], [out('198.51.100.130', '203.0.113.4', 23), [null, 'drop']],
    [h('10.9.1.1', '10.1.20.10', 443), ['hq-app', servers, '10.1.20.10', 443, '']], [h('10.9.1.1', '10.1.20.10', 444), [null, 'drop']],
    [h('10.9.5.1', '10.1.10.80', 3389), ['hq-rdp', users, '10.1.10.80', 3389, '']], [h('10.9.5.1', '10.1.10.81', 3389), [null, 'drop']],
    // note 2: from outside only the public addresses work
    [out('198.51.100.130', '10.1.20.10', 443), [null, 'drop']], [out('198.51.100.130', '10.1.20.20', 22), [null, 'drop']],
  ];
  cases.forEach(([got, wanted], i) => assert.deepEqual(got, wanted, `packet ${i}`));
});

// ---------------------------------------------------------------- review round 2

test('N1: HIP conditions hold the zone identification settings', () => {
  const objects = '<profiles><hip-profiles><entry name="h"><match>"o"</match></entry></hip-profiles></profiles>';
  for (const field of ['source-hip', 'destination-hip', 'hip-profiles']) {
    const key = (settings) => read(config({ rules: rule('r', {}, `<${field}>${m('h')}</${field}>`), objects })
      .replace('<entry name="b"><network>', `<entry name="b">${settings}<network>`)).stages[0].rules[0].match.conditions[0][0].key;
    assert.notEqual(key(''), key('<enable-user-identification>yes</enable-user-identification>'), field);
  }
});

test('a HIP name that only another kind of object has is undefined', () => {
  const [unread] = first({}, `<source-hip>${m('h')}</source-hip>`, { objects: `<address>${object('h', 'ip-netmask', '10.0.0.1')}</address>` }).unread;
  assert.equal(unread.shared, false);
});

test('the certificate behind an external list is part of its key', () => {
  const key = (pem) => first({ destination: m('f') }, '', {
    objects: '<external-list><entry name="f"><type><ip><certificate-profile>c</certificate-profile></ip></type></entry></external-list>',
    root: `<shared><certificate-profile><entry name="c"><CA><entry name="ca"/></CA></entry></certificate-profile><certificate><entry name="ca"><public-key>${pem}</public-key></entry></certificate></shared>`,
  }).match.destination.conditions[0].key;
  assert.notEqual(key('one'), key('two'));
});

test('a stray child in an empty shared rulebase is reported', () => {
  for (const type of ['security', 'nat']) {
    assert.equal(read(config({ root: `<shared><rulebase><${type}><rules><entyr/></rules></${type}></rulebase></shared>` })).notUnderstood.length, 1, type);
  }
});

test('note 8: schedules bring the clock and time zone into what is not compared', () => {
  const objects = '<schedule><entry name="s"><schedule-type><recurring><daily><member>09:00-17:00</member></daily></recurring></schedule-type></entry></schedule>';
  const listed = (more, extra = '<schedule>s</schedule>') => read(config({ rules: rule('r', {}, extra), objects, ...more })).notCompared;
  const what = 'the clock and time zone, which decide when schedules apply';
  const zoned = config({ rules: rule('r', {}, '<schedule>s</schedule>'), objects, system: '\n<timezone>UTC</timezone>' });
  const line = zoned.split('\n').findIndex((each) => each.startsWith('<timezone>')) + 1;
  assert.deepEqual(read(zoned).notCompared, [{ what, lines: [line] }]);
  assert.deepEqual(listed().map((each) => [each.what, each.lines.length]), [[what, 1]]);
  assert.deepEqual(listed({}, ''), []);
});

// ---------------------------------------------------------------- virtual routers and external zones

/** Zone a (ethernet1/1) stays in router "default"; zone b (ethernet1/2) moves to router "other". */
const split = (change = {}, otherRoutes = '') => config(change)
  .replace(m('ethernet1/1', 'ethernet1/2'), m('ethernet1/1'))
  .replace('</virtual-router>', `<entry name="other"><interface>${m('ethernet1/2')}</interface><routing-table><ip><static-route>${otherRoutes}</static-route></ip></routing-table></entry></virtual-router>`);
const here = (text) => read(text, { context: 'vsys1/default' });
const keys = (firewall, scope) => firewall.notUnderstood.filter((each) => each.scope === scope).map((each) => each.key);
const awayLines = (firewall, name) => firewall.notCompared.find((each) => each.what === `virtual router ${name}, compare it on its own`)?.lines;

test('routers: a rule between routers is not understood, with a key that follows the whole rule', () => {
  for (const zones of [{ from: m('a'), to: m('b') }, { from: m('b'), to: m('a') }, { from: m('any'), to: m('a') }, { from: m('a'), to: m('any') }]) {
    const found = (action) => here(split({ rules: rule('r', { ...zones, action }) }));
    assert.notDeepEqual(keys(found('allow'), 'policy'), keys(found('deny'), 'policy'), JSON.stringify(zones));
    assert.ok(found('allow').notUnderstood.every((each) => each.shared));
    assert.deepEqual(found('allow').notUnderstood, found('allow').notUnderstood);
    assert.equal(found('allow').stages[0].rules.length, 1);
  }
  const order = (first_, second) => keys(here(split({ rules: rule(first_, { from: m('a'), to: m('b') }) + rule(second, { from: m('a'), to: m('b') }) })), 'policy').sort();
  assert.notDeepEqual(order('x', 'y'), order('y', 'x'));
  const off = here(split({ rules: rule('r', { from: m('a'), to: m('b') }, '<disabled>yes</disabled>') }));
  assert.deepEqual(off.notUnderstood, here(split()).notUnderstood);
});

test('routers: default rules for traffic between routers are part of a key', () => {
  const override = '<default-security-rules><rules><entry name="interzone-default"><action>allow</action></entry></rules></default-security-rules>';
  assert.notDeepEqual(keys(here(split()), 'policy'), keys(here(split({ rulebase: override })), 'policy'));
  assert.deepEqual(read(config()).notUnderstood, []);
});

test('routers: a rule wholly in another router is listed for that router, with its lines', () => {
  const firewall = here(split({ rules: rule('r', { from: m('b'), to: m('b') }) }));
  assert.equal(keys(firewall, 'policy').length, keys(here(split()), 'policy').length);
  assert.equal(awayLines(firewall, 'other').length, 2);
  assert.equal(awayLines(here(split()), 'other').length, 1);
  const intra = here(split({ rules: rule('r', { from: m('a', 'b'), to: m('any') }, '<rule-type>intrazone</rule-type>') }));
  assert.equal(keys(intra, 'policy').length, keys(here(split()), 'policy').length);
});

test('routers: NAT and PBF rules between routers', () => {
  const nat = here(split({ nat: natRule('n', '') }));
  assert.equal(keys(nat, 'nat').length, 1);
  const pbf = (from, egress) => here(split({ rulebase: `<pbf><rules><entry name="p"><from><zone>${m(from)}</zone></from><action><forward><egress-interface>${egress}</egress-interface></forward></action></entry></rules></pbf>` }));
  const count = (firewall) => keys(firewall, 'policy').length - keys(here(split()), 'policy').length;
  assert.deepEqual([count(pbf('a', 'ethernet1/2')), pbf('a', 'ethernet1/2').steersTraffic.yes], [1, true]);
  assert.deepEqual([count(pbf('b', 'ethernet1/1')), pbf('b', 'ethernet1/1').steersTraffic.yes], [1, false]);
  const gone = pbf('b', 'ethernet1/2');
  assert.deepEqual([count(gone), gone.steersTraffic.yes, awayLines(gone, 'other').length > 1], [0, false, true]);
});

test('routers: next-vr routes and redistribution are not understood', () => {
  const hop = (to) => `<entry name="n"><destination>10.9.0.0/16</destination><nexthop><next-vr>${to}</next-vr></nexthop></entry>`;
  assert.equal(keys(here(split({ routes: hop('other') })), 'routes').length, 1);
  assert.equal(keys(here(split({}, hop('default'))), 'routes').length, 1);
  // the target router is part of the key
  const change = (address) => keys(here(split({ routes: hop('other') }).replace('10.0.0.1/24', address)), 'routes');
  assert.notDeepEqual(change('10.0.0.1/24'), change('10.0.0.2/24'));
  const redist = here(split().replace('<routing-table>', '<protocol><redist-profile><entry name="x"/></redist-profile></protocol><routing-table>'));
  assert.equal(keys(redist, 'routes').length, 1);
});

test('external zones are another place too', () => {
  const zones = '<entry name="x"><network><external><member>vsys2</member></external></network></entry>';
  const base = read(config({ zones }));
  const what = 'external zone x, compare it on its own';
  const found = (action) => read(config({ zones, rules: rule('r', { from: m('a'), to: m('x'), action }) }));
  assert.notDeepEqual(keys(found('allow'), 'policy'), keys(found('deny'), 'policy'));
  const only = read(config({ zones, rules: rule('r', { from: m('x'), to: m('x') }) }));
  assert.equal(keys(only, 'policy').length, keys(base, 'policy').length);
  assert.equal(only.notCompared.find((each) => each.what === what).lines.length, 2);
});

test('a name that resolves to nothing never makes a PBF or SD-WAN rule vanish', () => {
  const book = (type, body) => here(split({ rulebase: `<${type}><rules><entry name="p">${body}</entry></rules></${type}>` }));
  const pbf = (from) => book('pbf', `<from>${from}</from><action><discard/></action>`);
  const reported = (firewall) => firewall.notUnderstood.filter((each) => each.text.includes('is not defined')).map((each) => each.shared);
  for (const from of [`<zone>${m('nozone')}</zone>`, `<interface>${m('ethernet1/9')}</interface>`, `<zone>${m('b', 'nozone')}</zone>`]) {
    assert.deepEqual([pbf(from).steersTraffic.yes, reported(pbf(from))], [true, [false]], from);
  }
  assert.equal(pbf(`<zone>${m('b')}</zone>`).steersTraffic.yes, false);
  assert.equal(pbf(`<interface>${m('ethernet1/2')}</interface>`).steersTraffic.yes, false);
  const sdwan = book('sdwan', `<from>${m('nozone')}</from><to>${m('b')}</to>`);
  assert.deepEqual([sdwan.steersTraffic.yes, reported(sdwan)], [true, [false]]);
  const lost = here(split({ rules: rule('r', { from: m('nozone'), to: m('b') }), nat: natRule('n', '', { from: m('nozone'), to: m('b') }) }));
  assert.equal(lost.stages[0].rules[0].unread.length, 1);
  assert.equal(lost.dnat[0].unread.length, 1);
});

test('a next-vr route that is not installed for unicast is not reported', () => {
  const hop = (table) => `<entry name="n"><destination>10.9.0.0/16</destination><nexthop><next-vr>other</next-vr></nexthop><route-table><${table}/></route-table></entry>`;
  for (const [table, count] of [['unicast', 1], ['both', 1], ['multicast', 0], ['no-install', 0]]) {
    assert.equal(keys(here(split({ routes: hop(table) })), 'routes').length, count, table);
    assert.equal(keys(here(split({}, hop(table).replace('>other<', '>default<'))), 'routes').length, count, table);
  }
});

test('the key of the learned routes follows protocols and policies, not descriptions', () => {
  const protocol = '<protocol><redist-profile><entry name="R"><filter><destination><member>10.0.0.0/8</member></destination></filter></entry></redist-profile><ospf><enable>yes</enable><area><entry name="0.0.0.0"><interface><entry name="ethernet1/2"/></interface></entry></area><export-rules><entry name="R"/></export-rules></ospf></protocol>';
  const text = config().replace('<routing-table>', `${protocol}<routing-table>`);
  const learns = (each) => read(each).learnsRoutes;
  const base = learns(text);
  assert.match(base.key, /^panos:/);
  assert.ok(base.lines.length > 0);
  for (const [from, to] of [['name="0.0.0.0"', 'name="0.0.0.1"'], ['10.0.0.0/8', '10.0.0.0/9'], ['<export-rules><entry name="R"/></export-rules>', '']]) {
    assert.notEqual(learns(text.replace(from, to)).key, base.key, to);
  }
  const described = text.replace('<entry name="ethernet1/2"><layer3>', '<entry name="ethernet1/2"><comment>to the core</comment><layer3>').replace('<ospf>', '<ospf><comment>a &quot;quoted&quot; note</comment>');
  assert.equal(learns(described).key, base.key);
  assert.equal(learns(config()).key, '');
  const dhcp = (metric) => learns(config().replace('<ip><entry name="192.0.2.1/24"/></ip>', `<dhcp-client><enable>yes</enable><default-route-metric>${metric}</default-route-metric></dhcp-client>`)).key;
  assert.notEqual(dhcp(10), dhcp(200));
});

test('the key of the learned routes holds the whole config but rules, NAT, objects and remarks', () => {
  const protocol = '<protocol><ospf><enable>yes</enable></ospf></protocol>';
  const key = (parts = {}, change = (each) => each) => read(change(config(parts).replace('<routing-table>', `${protocol}<routing-table>`))).learnsRoutes.key;
  const base = key();
  const port = (body) => (text) => text.replace('<entry name="ethernet1/2"><layer3>', `<entry name="ethernet1/2">${body}<layer3>`);
  assert.notEqual(key({}, port('<link-state>down</link-state>')), base);
  assert.notEqual(key({}, (text) => text.replace('<layer3><ip><entry name="10.0.0.1/24"/></ip>', '<layer3><mtu>1400</mtu><ip><entry name="10.0.0.1/24"/></ip>')), base);
  assert.notEqual(key({ network: '<profiles><interface-management-profile><entry name="m"><ping>yes</ping></entry></interface-management-profile></profiles>' }), base);
  assert.equal(key({ rules: rule('r'), objects: `<address>${object('H', 'ip-netmask', '10.0.0.9')}</address>`, system: '<hostname>other</hostname>', root: '<mgt-config><users><entry name="x"/></users></mgt-config>' }, port('<comment>ospf area 9</comment>')), key({ objects: '<address/>' }));
});

// ---------------------------------------------------------------- wave 2

const noticed = (text) => {
  let firewall;
  try { firewall = read(text); } catch (error) { if (error instanceof ReaderError) return true; throw error; }
  return firewall.notUnderstood.length > 0 || firewall.stages[0].rules.some((each) => each.unread.length) || [...firewall.dnat, ...firewall.snat].some((each) => each.unread.length);
};

test('wave 2: an invented element next to any line of the office is noticed', () => {
  const lines = office.split('\n');
  const passed = [];
  for (let i = 2; i < lines.length - 1; i++) {
    const text = [...lines.slice(0, i), '<x-invented/>', ...lines.slice(i)].join('\n');
    // Management settings (hostname and the like) do not touch forwarded packets.
    const management = /<system>|<hostname>/.test(lines[i - 1]) || /<\/system>/.test(lines[i - 1]);
    if (!management && !noticed(text)) passed.push(`${i}: after ${lines[i - 1].trim()}`);
  }
  assert.deepEqual(passed, []);
});

test('wave 2: unknown elements in places a single check would miss', () => {
  for (const [from, to] of [
    ['<entry name="ethernet1/1"><layer3>', '<entry name="ethernet1/1"><x/><layer3>'],
    ['<interface><ethernet>', '<interface><x/><ethernet>'],
    ['<interface><member>ethernet1/1</member>', '<interface><x/><member>ethernet1/1</member>'],
    ['<routing-table><ip>', '<routing-table><ip><x/>'],
    ['<vsys><entry name="vsys1">', '<vsys><entry name="vsys1"><import><x/></import>'],
  ]) {
    const text = config();
    assert.ok(text.includes(from), from);
    assert.ok(noticed(text.replace(from, to)), to);
  }
  const scheduled = (body) => first({}, '<schedule>s</schedule>', { objects: `<schedule><entry name="s"><schedule-type><recurring><daily><member>09:00-17:00</member></daily>${body}</recurring></schedule-type></entry></schedule>` }).unread.length;
  assert.deepEqual([scheduled(''), scheduled('<x/>')], [0, 1]);
  assert.equal(first({}, '<option><disable-server-response-inspection>yes</disable-server-response-inspection></option><target><negate>no</negate></target><log-setting>x</log-setting>').unread.length, 0);
});

test('wave 2: a large config still reads quickly', () => {
  const many = Array.from({ length: 3000 }, (_, i) => rule(`r${i}`, { source: m('10.0.0.1'), destination: m('10.0.0.2') })).join('');
  const started = Date.now();
  assert.equal(read(config({ rules: many })).stages[0].rules.length, 3000);
  assert.ok(Date.now() - started < 3000);
});

test('wave 2 A: IPv6 is carried only by an interface that enables it', () => {
  assert.deepEqual(read(office).links.map((link) => [link.name, link.carries]), [
    ['ethernet1/1', { 6: true }], ['ethernet1/2', { 6: true }], ['ethernet1/3', { 6: false }], ['ethernet1/4', { 6: false }], ['tunnel.1', { 6: false }],
  ]);
  const off = office.replaceAll('<system>', '<setting><session><ipv6-firewalling>no</ipv6-firewalling></session></setting><system>');
  assert.deepEqual(read(off).links.map((link) => link.carries[6]), [null, null, false, false, false]);
});

test('wave 2 B: conditions that are true for some traffic are marked real', () => {
  const real = (change, extra, more, list = 'conditions') => {
    const { match } = first(change, extra, more);
    return (list === 'conditions' ? match.conditions.flat() : match[list].conditions).map((each) => each.real === true);
  };
  const schedule = (kind) => ({ objects: `<schedule><entry name="s"><schedule-type>${kind}</schedule-type></entry></schedule>` });
  assert.deepEqual(real({ application: m('ssl') }), [true]);
  assert.deepEqual(real({ application: m('ssl'), service: m('application-default') }), [true, false]);
  assert.deepEqual(real({}, `<category>${m('gambling')}</category>`), [true]);
  assert.deepEqual(real({}, '<category><member>empty</member></category>', { objects: '<profiles><custom-url-category><entry name="empty"><type>URL List</type><list/></entry></custom-url-category></profiles>' }), [false]);
  const site = { objects: `<address>${object('f', 'fqdn', 'a.example.com')}</address>` };
  assert.deepEqual(real({ source: m('f'), destination: m('US') }, '', site, 'source'), [true]);
  assert.deepEqual(real({ destination: m('US', 'panw-known-ip-list') }, '', {}, 'destination'), [true, true]);
  const user = `<source-user>${m('bob')}</source-user>`;
  assert.deepEqual(real({}, user), [false], 'no user identification in the zone, so it is never true');
  assert.equal(read(config({ rules: rule('r', {}, user) }).replace('<entry name="b"><network>', '<entry name="b"><enable-user-identification>yes</enable-user-identification><network>')).stages[0].rules[0].match.conditions[0][0].real, true);
  assert.equal(read(config({ rules: rule('r', {}, `<source-user>${m('known-user')}</source-user>`) }).replace('<entry name="b"><network>', '<entry name="b"><enable-user-identification>yes</enable-user-identification><network>')).stages[0].rules[0].match.conditions[0][0].real, undefined);
  assert.deepEqual(real({}, '<schedule>s</schedule>', schedule(`<recurring><daily>${m('09:00-17:00')}</daily></recurring>`)), [true]);
  assert.deepEqual(real({}, '<schedule>s</schedule>', schedule(`<non-recurring>${m('2026/01/01@00:00-2026/01/02@00:00')}</non-recurring>`)), [false]);
  assert.deepEqual(real({}, '<schedule>s</schedule>', schedule('<recurring><daily/></recurring>')), [false]);
  assert.deepEqual(real({}, `<source-hip>${m('no-hip')}</source-hip>`), [false]);
});

test('wave 2 C: an unknown option keeps what was read of a route or NAT rule', () => {
  const route = (body) => read(config({ routes: `<entry name="x"><destination>10.9.0.0/16</destination><interface>ethernet1/1</interface>${body}</entry>` }));
  for (const body of ['<frob/>', '<metric>x</metric>', '<admin-dist>x</admin-dist>', '<nexthop><ip-address>192.0.2.9</ip-address><fqdn>a.example.com</fqdn></nexthop>']) {
    assert.deepEqual([route(body).routes.length, route(body).notUnderstood.map((each) => each.scope)], [1, ['routes']], body);
  }
  assert.equal(route('<nexthop><next-lr>x</next-lr></nexthop>').routes.length, 0);
  const nat = read(config({ nat: natRule('n', '<frob/><source-translation><dynamic-ip-and-port><translated-address><member>192.0.2.20</member></translated-address></dynamic-ip-and-port></source-translation><destination-translation><translated-address>10.0.0.9</translated-address></destination-translation>', { destination: m('192.0.2.9') }) }));
  assert.deepEqual([nat.snat[0].to.kind, nat.dnat[0].map.length, nat.snat[0].unread.length, nat.notUnderstood.map((each) => each.scope)], ['pool', 1, 1, ['nat']]);
  // what cannot be read is left out, and the model stays valid
  const six = read(config({ nat: natRule('n', '<source-translation><static-ip><translated-address>2001:db8::1</translated-address><bi-directional>yes</bi-directional></static-ip></source-translation>', { source: m('10.0.0.10') }) }));
  assert.deepEqual([six.snat[0].to.kind, six.dnat.length, six.dnat[0].unread.length > 0], ['none', 1, true]);
  const port = read(config({ nat: natRule('n', '<destination-translation><translated-address>10.0.0.9</translated-address><translated-port>abc</translated-port></destination-translation>', { destination: m('192.0.2.9') }) }));
  assert.deepEqual(port.dnat[0].ports, []);
});

/** Ordinary settings of the sections the reader reads, default values written out, and two virtual routers. */
function ordinary() {
  const l3 = (address) => `<ip><entry name="${address}"/></ip><ipv6><enabled>no</enabled><interface-id>EUI-64</interface-id><neighbor-discovery><enable-dad>no</enable-dad></neighbor-discovery><address><entry name="2001:db8::1/64"><enable-on-interface>yes</enable-on-interface><advertise><enable>no</enable></advertise></entry></address></ipv6><mtu>1500</mtu><adjust-tcp-mss><enable>no</enable></adjust-tcp-mss><interface-management-profile>ping</interface-management-profile><lldp><enable>no</enable></lldp><ndp-proxy><enabled>no</enabled></ndp-proxy><arp><entry name="192.0.2.77"><hw-address>00:00:5e:00:53:01</hw-address></entry></arp><untagged-sub-interface>no</untagged-sub-interface><sdwan-link-settings><enable>no</enable></sdwan-link-settings><dhcp-client><enable>no</enable><create-default-route>yes</create-default-route></dhcp-client>`;
  const port = (name, address, units = '') => `<entry name="${name}"><link-state>auto</link-state><comment>c</comment><layer3>${l3(address)}${units}</layer3></entry>`;
  const unit = (name, address) => `<units><entry name="${name}"><tag>5</tag><comment>c</comment>${l3(address)}</entry></units>`;
  const route = (name, to, table) => `<entry name="${name}"><destination>${to}</destination><interface>ethernet1/1</interface><nexthop><ip-address>192.0.2.254</ip-address></nexthop><metric>10</metric><admin-dist>10</admin-dist><route-table><${table}/></route-table><bfd><profile>None</profile></bfd><path-monitor><enable>no</enable><failure-condition>any</failure-condition></path-monitor></entry>`;
  const router = (name, names, routes) => `<entry name="${name}"><interface>${m(...names)}</interface><ecmp><enable>no</enable><max-path>2</max-path></ecmp><multicast><enable>no</enable></multicast><admin-dists><static>10</static><static-ipv6>10</static-ipv6><ebgp>20</ebgp></admin-dists><protocol><bgp><enable>no</enable></bgp><ospf><enable>no</enable></ospf><ospfv3><enable>no</enable></ospfv3><rip><enable>no</enable></rip></protocol><routing-table><ip><static-route>${routes}</static-route></ip><ipv6><static-route/></ipv6></routing-table></entry>`;
  const zone = (name, member) => `<entry name="${name}"><network><layer3>${m(member)}</layer3><zone-protection-profile>z</zone-protection-profile><log-setting>l</log-setting><enable-packet-buffer-protection>yes</enable-packet-buffer-protection></network><enable-user-identification>no</enable-user-identification><enable-device-identification>no</enable-device-identification><user-acl><include-list/><exclude-list/></user-acl><device-acl><include-list/></device-acl></entry>`;
  const all = ['ethernet1/1', 'ethernet1/2', 'ethernet1/3', 'ethernet1/1.5', 'ethernet1/2.5', 'tunnel.1', 'tunnel.2'];
  const logging = '<log-start>no</log-start><log-end>yes</log-end>';
  return `<config><mgt-config/><shared><application/><certificate/></shared><devices><entry name="localhost.localdomain">
<deviceconfig><system><hostname>fw</hostname><timezone>UTC</timezone></system><setting><session><ipv6-firewalling>yes</ipv6-firewalling></session></setting></deviceconfig>
<network><interface><ethernet>${port('ethernet1/1', '192.0.2.1/24', unit('ethernet1/1.5', '10.5.0.1/24'))}${port('ethernet1/2', '10.0.0.1/24', unit('ethernet1/2.5', '10.6.0.1/24'))}${port('ethernet1/3', '10.3.0.1/24')}${port('ethernet1/4', '10.4.0.1/24')}</ethernet>
<loopback><units/></loopback><vlan><units/></vlan><tunnel><units><entry name="tunnel.1"><comment>c</comment><mtu>1400</mtu></entry><entry name="tunnel.2"><mtu>1400</mtu><ip><entry name="10.7.0.1/30"/></ip></entry></units></tunnel></interface>
<profiles/><ike/><tunnel><ipsec><entry name="t"><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec></tunnel><virtual-wire/><dns-proxy/>
<virtual-router>${router('default', ['ethernet1/1', 'ethernet1/3', 'ethernet1/1.5', 'tunnel.1'], route('u', '10.9.0.0/16', 'unicast') + route('b', '10.10.0.0/16', 'both'))}${router('other', ['ethernet1/2', 'ethernet1/2.5', 'tunnel.2'], route('o', '10.11.0.0/16', 'unicast'))}</virtual-router></network>
<vsys><entry name="vsys1"><display-name>one</display-name><setting/><import><network><interface>${m(...all)}</interface></network></import>
<zone>${zone('a', 'ethernet1/1')}${zone('c', 'ethernet1/3')}${zone('b', 'ethernet1/2')}</zone>
<address><entry name="h"><ip-netmask>10.3.0.9</ip-netmask><description>d</description><tag>${m('t')}</tag></entry></address>
<address-group><entry name="g"><static>${m('h')}</static><description>d</description></entry></address-group>
<service><entry name="s"><protocol><tcp><port>443</port><override><no/></override></tcp></protocol><description>d</description></entry></service>
<service-group><entry name="sg"><members>${m('s')}</members></entry></service-group>
<schedule><entry name="w"><schedule-type><recurring><daily>${m('09:00-17:00')}</daily></recurring></schedule-type></entry></schedule>
<rulebase><security><rules>${rule('r', { from: m('c'), to: m('a'), source: m('g'), service: m('sg'), 'source-user': m('any'), category: m('any') }, `<schedule>w</schedule><rule-type>universal</rule-type><negate-source>no</negate-source><negate-destination>no</negate-destination><disabled>no</disabled><source-hip>${m('any')}</source-hip><destination-hip>${m('any')}</destination-hip><option><disable-server-response-inspection>no</disable-server-response-inspection></option>${logging}`)}</rules></security>
<nat><rules>${natRule('n', '<to-interface>any</to-interface><active-active-device-binding>0</active-active-device-binding><nat-type>ipv4</nat-type><disabled>no</disabled>', { from: m('c'), to: m('a') })}</rules></nat>
<default-security-rules><rules><entry name="interzone-default"><action>deny</action>${logging}</entry></rules></default-security-rules><application-override><rules/></application-override><pbf><rules/></pbf></rulebase>
</entry></vsys></entry></devices></config>`;
}

test('ordinary optional settings are all understood', () => {
  const firewall = read(ordinary(), { context: 'vsys1/default' });
  // Two routers always bring the entry for the default rules between them.
  assert.deepEqual(firewall.notUnderstood.filter((each) => !each.key.startsWith('panos:defaults between routers')).map((each) => `${each.line} ${each.scope} ${each.text}`), []);
  assert.deepEqual(firewall.stages[0].rules.flatMap((each) => each.unread.map((u) => u.text)), []);
  assert.deepEqual(firewall.dnat.flatMap((each) => each.unread.map((u) => u.text)), []);
  assert.equal(firewall.routes.length, 2);
  assert.equal(firewall.notCompared.filter((each) => each.what.includes('IPsec tunnel t ')).length, 1);
});

test('an unknown route-table value is still reported', () => {
  const routes = '<entry name="x"><destination>10.9.0.0/16</destination><interface>ethernet1/1</interface><route-table><frob/></route-table></entry>';
  assert.deepEqual(read(config({ routes })).notUnderstood.map((each) => each.scope), ['routes']);
});

const switched = ({ kind = 'virtual-wire', tags = '10', pair = ['ethernet1/5', 'ethernet1/6'], vlanPort = 'ethernet1/6', unitTag = '10' } = {}) => config({
  eth: `<entry name="ethernet1/5"><${kind}><units><entry name="ethernet1/5.1"><tag>${unitTag}</tag></entry></units></${kind}></entry><entry name="ethernet1/6"><${kind}/></entry>`,
  network: kind === 'layer2'
    ? `<vlan><entry name="v10"><interface>${m('ethernet1/5', vlanPort)}</interface></entry></vlan>`
    : `<virtual-wire><entry name="vw"><interface1>${pair[0]}</interface1><interface2>${pair[1]}</interface2><tag-allowed>${tags}</tag-allowed></entry></virtual-wire>`,
  zones: `<entry name="v"><network><${kind}>${m('ethernet1/5', 'ethernet1/6')}</${kind}></network></entry>`,
});
const linkBlockers = (options) => read(switched(options)).notUnderstood.filter((each) => each.scope === 'links').map((each) => each.key).sort();

test('virtual-wire and layer 2 settings are in the key of the blocker', () => {
  assert.notDeepEqual(linkBlockers(), linkBlockers({ tags: '0-4094' }));
  assert.notDeepEqual(linkBlockers(), linkBlockers({ pair: ['ethernet1/6', 'ethernet1/5'] }));
  assert.notDeepEqual(linkBlockers({ kind: 'layer2' }), linkBlockers({ kind: 'layer2', vlanPort: 'ethernet1/9' }));
  assert.notDeepEqual(linkBlockers({ kind: 'layer2' }), linkBlockers({ kind: 'layer2', unitTag: '11' }));
  assert.deepEqual(linkBlockers(), linkBlockers());
});

const MARK = 'zzSECRETzz';
/** Everything a person can be shown about one config: what the report prints from a reader. */
function shown(text) {
  try {
    const firewall = readPanos(text);
    const rules = [...firewall.stages.flatMap((stage) => stage.rules), ...firewall.dnat, ...firewall.snat];
    return JSON.stringify([firewall.notUnderstood.map((each) => each.text), rules.flatMap((each) => each.unread.map((u) => u.text)), firewall.notCompared,
      rules.flatMap((each) => [each.match.source, each.match.destination, each.match.services].flatMap((part) => part.conditions.map((c) => c.label))),
      rules.flatMap((each) => each.match.conditions.flat().map((c) => c.label)), firewall.learnsRoutes.why, firewall.links.map((link) => link.name)]);
  } catch (error) {
    return error.message;
  }
}

test('no config value is ever shown', () => {
  const secrets = [
    `<mgt-config><users><entry name="x"><phash>${MARK}</phash></entry></users></mgt-config>`,
    `<frob-key>${MARK}</frob-key>`,
    `<frob-key value="${MARK}"/>`,
    `<frob-key><inner>${MARK}</inner></frob-key>`,
  ];
  const lines = office.split('\n');
  for (let at = 1; at < lines.length; at++) {
    for (const secret of secrets) {
      const output = shown([...lines.slice(0, at), secret, ...lines.slice(at)].join('\n'));
      assert.ok(!output.includes(MARK), `line ${at} ${secret}\n${output.split('\n').find((each) => each.includes(MARK))}`);
    }
    // In place of each value, and in XML that breaks in the middle of a secret.
    const replaced = lines[at - 1].replace(/>([^<>\s][^<>]*)<\/(action|type|rule-type|disabled|negate-source|translated-port|destination|metric|admin-dist|ip-netmask|port|enable)>/, `>${MARK}</$2>`);
    for (const broken of [replaced, `<phash>ab<${MARK}>cd</phash>`, `<phash>ab</${MARK}>cd</phash>`, `<phash>ab&${MARK};</phash>`, `<phash>${MARK}<x/></phash>`]) {
      const output = shown([...lines.slice(0, at - 1), broken, ...lines.slice(at)].join('\n'));
      // A value that is a name of something (an address a rule refers to) may be shown.
      if (broken === replaced && /<(destination|ip-netmask)>/.test(broken)) continue;
      assert.ok(!output.includes(MARK), `line ${at} ${broken}\n${output.split('\n').find((each) => each.includes(MARK))}`);
    }
  }
  // Through the report itself, for a value in an unknown statement of a rule.
  const changed = office.replace('<action>allow</action>', `<action>allow</action><frob-key>${MARK}</frob-key>`);
  const report = compareFirewalls(readConfig(office), readConfig(changed), { texts: { left: office, right: changed } });
  assert.ok(![toText(report), toMarkdown(report), toJson(report)].join('').includes(MARK));
});

const attached = ({ tag = '10', member = 'ethernet1/7', vlanPort = 'ethernet1/5', description = '' } = {}) => read(config({
  eth: `<entry name="ethernet1/3"><layer3><units><entry name="ethernet1/3.5"><tag>${tag}</tag><comment>${description}</comment></entry></units></layer3></entry>
<entry name="ethernet1/5"><layer2><units><entry name="ethernet1/5.1"><tag>30</tag></entry></units></layer2></entry><entry name="ethernet1/6"><layer2/></entry>
<entry name="${member}"><aggregate-group>ae1</aggregate-group></entry>`,
  network: `<vlan><entry name="v30"><interface>${m(vlanPort === 'ethernet1/5' ? 'ethernet1/5.1' : vlanPort)}</interface><virtual-interface><interface>vlan.3</interface></virtual-interface></entry></vlan>`,
  zones: `<entry name="c"><network><layer3>${m('ethernet1/3.5', 'ae1', 'vlan.3')}</layer3></network></entry>`,
}).replace('</ethernet>', '</ethernet><aggregate-ethernet><entry name="ae1"><layer3/></entry></aggregate-ethernet><vlan><units><entry name="vlan.3"/></units></vlan>'));
const attachment = (options, name) => attached(options).links.find((link) => link.name === name).attachment;

test('a link says which wire and VLAN it hangs on', () => {
  assert.equal(attachment({}, 'ethernet1/3.5').vlan, 10);
  assert.notEqual(attachment({}, 'ethernet1/3.5').key, attachment({ tag: '11' }, 'ethernet1/3.5').key);
  assert.equal(attachment({}, 'ethernet1/3.5').key, attachment({ description: 'other words' }, 'ethernet1/3.5').key);
  assert.equal(attachment({}, 'ethernet1/1').vlan, null);
  assert.notEqual(attachment({}, 'ae1').key, attachment({ member: 'ethernet1/8' }, 'ae1').key);
  assert.equal(attachment({}, 'vlan.3').vlan, 30);
  assert.notEqual(attachment({}, 'vlan.3').key, attachment({ vlanPort: 'ethernet1/6' }, 'vlan.3').key);
  assert.ok(attachment({}, 'ethernet1/1').lines.length > 0);
});

test('how equal routes share traffic is in tieKey', () => {
  const key = (ecmp) => read(config().replace('<routing-table>', `${ecmp}<routing-table>`)).tieKey;
  const weighted = (weight) => `<ecmp><enable>yes</enable><algorithm><weighted-round-robin><interface><entry name="ethernet1/1"><weight>${weight}</weight></entry></interface></weighted-round-robin></algorithm></ecmp>`;
  assert.notEqual(key(weighted(10)), key(weighted(20)));
  assert.notEqual(key(weighted(10)), key(''));
  assert.equal(key(''), key('<ecmp><enable>no</enable></ecmp>'));
  assert.ok(key('').startsWith('panos:'));
});

const withRules = (...rules) => config({ rules: rules.map(([name, apps, service = 'any']) => rule(name, { application: m(...apps), service: m(service) })).join('') });
const verdict = (left, right) => compareFirewalls(readConfig(left), readConfig(right), { texts: { left, right } }).verdict;

test('ping beside other applications is a protocol match of its own', () => {
  for (const service of ['any', 'application-default']) {
    const together = withRules(['r', ['ssl', 'ping'], service]);
    assert.equal(verdict(together, withRules(['p', ['ping'], service], ['s', ['ssl'], service])), 'same');
    assert.equal(verdict(together, withRules(['p', ['ping']], ['r', ['ssl', 'ping'], service])), 'same');
  }
  const [ping, ssl] = read(withRules(['r', ['ssl', 'ping']])).stages[0].rules;
  assert.deepEqual([ping.match.services.terms.map((term) => term.icmp.type), ping.match.conditions], [[8], []]);
  assert.deepEqual(ssl.match.conditions.map((any) => any.map((each) => each.key)), [['app:https']]);
  // With ports listed, ping matches nothing.
  assert.deepEqual(read(withRules(['r', ['ping'], 'service-http'])).stages[0].rules[0].match.services.terms, []);
});

test('an application that is an IP protocol never matches another protocol', () => {
  const rules = read(withRules(['r', ['gre', 'icmp', 'ssl']])).stages[0].rules;
  assert.deepEqual(rules.map((each) => [each.match.services.terms.map((term) => term.protocol), each.match.conditions.flat().map((c) => Boolean(c.real))]), [
    [[47], [false]], [[1], [false]], [['any'], [true]],
  ]);
  const deny = rule('d', { service: m('service-http'), action: 'deny' });
  assert.equal(verdict(config({ rules: rule('r', { application: m('icmp') }) }), config({ rules: deny + rule('r', { application: m('icmp') }) })), 'same');
});

test('settings that can touch transit packets are listed as not compared', () => {
  const listed = (more) => read(config(more)).notCompared.map((each) => each.what);
  const port = (body) => ({ eth: `<entry name="ethernet1/3"><layer3><ip><entry name="10.3.0.1/24"/></ip>${body}</layer3></entry>`, zones: `<entry name="c"><network><layer3>${m('ethernet1/3')}</layer3></network></entry>` });
  const inRouter = (more, body) => config(more).replace('<routing-table>', `${body}<routing-table>`);
  for (const [body, what] of [
    ['<mtu>1400</mtu>', 'MTU'], ['<adjust-tcp-mss><enable>yes</enable></adjust-tcp-mss>', 'TCP MSS'], ['<arp><entry name="10.3.0.9"/></arp>', 'static ARP'],
    ['<ndp-proxy><enabled>yes</enabled></ndp-proxy>', 'NDP proxy'], ['<bonjour><enable>yes</enable></bonjour>', 'Bonjour'],
  ]) assert.ok(listed(port(body)).some((each) => each.startsWith(what)), what);
  assert.ok(read(inRouter({}, '<multicast><enable>yes</enable></multicast>')).notCompared.some((each) => each.what === 'multicast routing'));
  const route = '<entry name="x"><destination>10.9.0.0/16</destination><interface>ethernet1/1</interface><bfd><profile>default</profile></bfd></entry>';
  assert.ok(listed({ routes: route }).includes('BFD on route x'));
  assert.ok(listed({ network: '<dhcp><interface><entry name="ethernet1/2"><relay><ip><enabled>yes</enabled></ip></relay></entry></interface></dhcp>' }).includes('DHCP relay'));
  assert.ok(listed({ network: '<qos><interface/></qos>' }).includes('QoS on interfaces'));
  assert.ok(read(config().replace('</deviceconfig>', '<setting><session><tcp-reject-non-syn>no</tcp-reject-non-syn></session></setting></deviceconfig>')).notCompared.some((each) => each.what === 'device setting session'));
  assert.ok(listed({ vsys: '<global-protect><global-protect-gateway/></global-protect>' }).includes('GlobalProtect'));
  assert.ok(listed({ rules: rule('q', {}, '<qos><marking><ip-dscp>ef</ip-dscp></marking></qos>') }).includes('QoS marking on rule q'));
});

test('a setting that decides whether a rule applies or what a name means is read', () => {
  const ha = '<high-availability><enabled>yes</enabled><group><mode><active-active><device-id>0</device-id></active-active></mode></group></high-availability>';
  const bound = (value) => config({ nat: natRule('n', `<active-active-device-binding>${value}</active-active-device-binding>`) }).replace('</deviceconfig>', `${ha}</deviceconfig>`);
  assert.equal(read(bound('1')).dnat[0].unread.length, 1);
  assert.deepEqual(read(bound('both')).dnat[0].unread, []);
  const group = (user) => read(config({ rules: rule('r', { 'source-user': m('staff') }), vsys: `<local-user-database><user-group><entry name="staff"><user>${m(user)}</user></entry></user-group></local-user-database>` })).stages[0].rules[0].match.conditions[0][0].key;
  assert.notEqual(group('ann'), group('bob'));
});

test('system settings with no known effect are named, never skipped in silence', () => {
  const device = `<deviceconfig><system><hostname>fw</hostname><timezone>UTC</timezone><panorama><local-panorama/></panorama><ntp-servers><x>s3cret</x></ntp-servers></system>
<setting><session/><zip><enable>s3cret</enable></zip><management><idle-timeout>5</idle-timeout></management></setting>
<high-availability><enabled>yes</enabled></high-availability></deviceconfig>`;
  const found = read(config().replace('<deviceconfig><system></system></deviceconfig>', device)).notCompared.filter((each) => each.what.startsWith('system settings'));
  assert.deepEqual(found.map((each) => [each.what, each.lines.length]), [['system settings: system/ntp-servers, setting/zip, setting/management, high-availability/enabled', 3]]);
  assert.deepEqual(read(office).notCompared.filter((each) => each.what.startsWith('system settings')), []);
});

test('a saved active-active section does nothing when high availability is off', () => {
  // An absent element is not known to mean off, so the section still counts.
  for (const [enabled, unread] of [['<enabled>no</enabled>', 0], ['', 1]]) {
    const ha = `<high-availability>${enabled}<group><mode><active-active><device-id>0</device-id></active-active></mode></group></high-availability>`;
    const text = config({ nat: natRule('n', '<active-active-device-binding>1</active-active-device-binding>') }).replace('</deviceconfig>', `${ha}</deviceconfig>`);
    assert.equal(read(text).dnat[0].unread.length, unread);
  }
});

// ---- virtual wires ----

const wireZones = ['in1', 'out1', 'in2', 'out2'];
const zonesOf = (ports) => wireZones.map((zone, i) => `<entry name="${zone}"><network><virtual-wire>${m(...(ports[i] ?? []))}</virtual-wire></network></entry>`).join('');
const wireEntry = (name, one, two, extra = '') => `<entry name="${name}">${one ? `<interface1>${one}</interface1>` : ''}${two ? `<interface2>${two}</interface2>` : ''}${extra}</entry>`;
const wirePort = (name, extra = '', inside = '<lldp><enable>no</enable></lldp>') => `<entry name="${name}"><virtual-wire>${inside}</virtual-wire>${extra}</entry>`;
const [p1, p2, p3, p4] = ['ethernet1/1', 'ethernet1/2', 'ethernet1/3', 'ethernet1/4'];
const WEB = [rule('web', { from: m('in1'), to: m('out1'), service: m('service-https') }), rule('back', { from: m('out2'), to: m('in2') })].join('');
const ALL_ALLOW = rule('all', { from: m('any'), to: m('any') });
const ALL_DENY = rule('none', { from: m('any'), to: m('any'), action: 'deny' });

/** Two virtual wires between four ports, one zone per port. */
function wired({
  rules = WEB, nat = '', rulebase = '', system = '', ipv6 = '', interfaces = '',
  ports = [p1, p2, p3, p4].map((name) => wirePort(name)).join(''),
  wires = wireEntry('left', p1, p2) + wireEntry('right', p3, p4),
  zones = [[p1], [p2], [p3], [p4]], extraZones = '', imported = [p1, p2, p3, p4],
} = {}) {
  return `<config><devices><entry name="localhost.localdomain">
<deviceconfig><system>${system}</system>${ipv6 && `<setting><session><ipv6-firewalling>${ipv6}</ipv6-firewalling></session></setting>`}</deviceconfig>
<network><interface><ethernet>${ports}</ethernet>${interfaces}</interface><virtual-wire>${wires}</virtual-wire></network>
<vsys><entry name="vsys1">
<import><network><interface>${m(...imported)}</interface></network></import>
<zone>${zonesOf(zones)}${extraZones}</zone>
<rulebase><security><rules>${rules}</rules></security><nat><rules>${nat}</rules></nat>${rulebase}</rulebase>
</entry></vsys></entry></devices></config>`;
}
const compareWired = (one = {}, two = {}) => compareFirewalls(read(wired(one)), read(wired(two)));
const verdictOf = (one, two) => compareWired(one, two).verdict;
const MULTICAST_ON = '<multicast-firewalling><enable>yes</enable></multicast-firewalling>';
const wires = (extra = '', extra2 = extra) => wireEntry('left', p1, p2, extra) + wireEntry('right', p3, p4, extra2);

/** The outcome of one packet by the oracle, ingress and egress as link names. */
function send(firewall, ingress, source, destination, extra = {}) {
  const ids = new Map(firewall.links.map((link, i) => [link.name, i]));
  const family = parseIp(source).family;
  const { outcome, rule: by } = outcomeOf(firewall, 'left', ids, {
    ingress: ids.get(ingress), egress: 0, family, protocol: 6, source: parseIp(source).value, sourcePort: 40000,
    destination: parseIp(destination).value, destinationPort: 443, conditions: new Map(), ...extra,
  });
  return [outcome.kind, outcome.egress === null ? null : firewall.links[outcome.egress].name, by];
}

test('virtual wire: two wires, four zones', () => {
  const firewall = read(wired());
  clean(firewall);
  assert.deepEqual(firewall.links.map((link) => [link.name, link.zone, link.kind, link.addresses.length, link.enabled, Boolean(link.attachment), link.carries]),
    [[p1, 'in1'], [p2, 'out1'], [p3, 'in2'], [p4, 'out2']].map(([name, zone]) => [name, zone, 'port', 0, true, true, undefined]));
  assert.deepEqual(firewall.dnat.map((each) => [each.in.join(), each.family, each.forcesOut, each.map.length, each.ports.length]),
    [[p1, p2], [p2, p1], [p3, p4], [p4, p3]].flatMap(([from, to]) => [4, 6].map((family) => [from, family, to, 0, 0])));
  assert.deepEqual(firewall.stages[0].rules.map((each) => each.name), ['virtual wire left: multicast', 'virtual wire right: multicast', 'web', 'back']);
});

test('virtual wire: a packet leaves by the partner, IPv4 and IPv6, and never by the other wire', () => {
  const firewall = read(wired({ rules: ALL_ALLOW }));
  for (const [from, to] of [[p1, p2], [p2, p1], [p3, p4], [p4, p3]]) {
    assert.deepEqual(send(firewall, from, '192.0.2.5', '198.51.100.7'), ['forward', to, 'all']);
    assert.deepEqual(send(firewall, from, '2001:db8::5', '2001:db8:1::7'), ['forward', to, 'all']);
  }
  const judged = read(wired());
  assert.deepEqual(send(judged, p1, '2001:db8::5', '2001:db8:1::7'), ['forward', p2, 'web']);
  assert.deepEqual(send(judged, p1, '2001:db8::5', '2001:db8:1::7', { destinationPort: 22 }), ['drop', null, null]);
});

test('virtual wire: same against itself, and what does not decide where a packet goes', () => {
  const report = compareWired();
  assert.equal(report.verdict, 'same', report.headline);
  assert.equal(verdictOf({}, { wires: wireEntry('one', p1, p2) + wireEntry('two', p3, p4) }), 'same');
  assert.equal(verdictOf({}, { wires: wires('<description>x</description><link-state-pass-through><enable>yes</enable></link-state-pass-through>') }), 'same');
  assert.equal(verdictOf({}, { wires: wires('<tag-allowed>0</tag-allowed><multicast-firewalling><enable>no</enable></multicast-firewalling>') }), 'same');
});

test('virtual wire: differences, with the rule and the links', () => {
  const report = compareWired({}, { rules: WEB.replace('allow', 'deny') });
  assert.equal(report.verdict, 'different');
  const [{ left, right, from, to }] = report.differences;
  assert.deepEqual([left.result, right.result, from, to], ['allowed by web', 'dropped by web', [p1], [p2]]);
  for (const text of [toText(report), toMarkdown(report), toJson(report)]) assert.doesNotMatch(text, /translat|destination-nat/i);
  assert.notEqual(verdictOf({}, { wires: wireEntry('left', p1, p4) + wireEntry('right', p3, p2) }), 'same');
  assert.equal(verdictOf({ rules: ALL_ALLOW }, { rules: ALL_ALLOW, wires: wireEntry('left', p1, p4) + wireEntry('right', p3, p2) }), 'different');
  assert.equal(verdictOf({}, { zones: [[p3], [p2], [p1], [p4]] }), 'different');
  assert.equal(verdictOf({}, { ports: wirePort(p1, '<link-state>down</link-state>') + [p2, p3, p4].map((name) => wirePort(name)).join('') }), 'different');
});

test('virtual wire: multicast passes the rules by unless multicast firewalling is on', () => {
  const on = { wires: wires(MULTICAST_ON) };
  assert.equal(verdictOf({ rules: ALL_DENY }, { rules: ALL_DENY, ...on }), 'different');
  assert.equal(verdictOf({ rules: ALL_ALLOW }, { rules: ALL_ALLOW, ...on }), 'same');
  const firewall = read(wired({ rules: ALL_DENY }));
  assert.deepEqual(send(firewall, p1, '192.0.2.5', '224.0.0.251'), ['forward', p2, 'virtual wire left: multicast']);
  assert.deepEqual(send(firewall, p4, '2001:db8::5', 'ff02::fb'), ['forward', p3, 'virtual wire right: multicast']);
  assert.deepEqual(send(firewall, p1, '192.0.2.5', '198.51.100.7'), ['drop', null, 'none']);
  assert.deepEqual(send(read(wired({ rules: ALL_DENY, ...on })), p1, '192.0.2.5', '224.0.0.251'), ['drop', null, 'none']);
});

test('virtual wire: with IPv6 firewalling off, IPv6 passes the rules by', () => {
  const off = { ipv6: 'no' };
  assert.equal(verdictOf({ rules: ALL_ALLOW, ...off }, { rules: ALL_DENY, ...off }), 'different');
  assert.equal(verdictOf({ rules: ALL_DENY }, { rules: ALL_DENY, ...off }), 'different');
  const only6 = rule('no6', { from: m('any'), to: m('any'), destination: m('2001:db8::1'), action: 'deny' });
  assert.equal(verdictOf({ rules: only6 + ALL_ALLOW }, { rules: ALL_ALLOW }), 'different');
  assert.equal(verdictOf({ rules: only6 + ALL_ALLOW, ...off }, { rules: ALL_ALLOW, ...off }), 'same');
  const firewall = read(wired({ rules: ALL_DENY, wires: wires(MULTICAST_ON), ...off }));
  assert.deepEqual(send(firewall, p1, '2001:db8::5', '2001:db8:1::7'), ['forward', p2, 'virtual wire left: IPv6']);
  assert.deepEqual(send(firewall, p1, '192.0.2.5', '198.51.100.7'), ['drop', null, 'none']);
});

test('virtual wire: the report counts the rules of the config, and calls no source unlikely for want of routes', () => {
  const report = compareWired({}, { rules: WEB.replace('allow', 'deny') });
  assert.match(toText(report), /old: .*\(panos, 2 rules\)/);
  assert.equal(report.left.rules.filter((each) => !each.builtIn).length, read(wired()).stages[0].rules.length - 2);
  assert.ok(report.differences.every((each) => !each.unlikelySource));
  assert.doesNotMatch(toText(report), /unlikely source|tcp 0\./);
});

test('virtual wire: tag-allowed, NAT, PBF and an odd IPv6 firewalling value block only when the sides differ', () => {
  const nat = natRule('out', '<source-translation><dynamic-ip-and-port><translated-address><member>192.0.2.9</member></translated-address></dynamic-ip-and-port></source-translation>', { from: m('in1'), to: m('out1') });
  const nat2 = natRule('other', '', { from: m('in2'), to: m('out2') });
  const pbf = '<pbf><rules><entry name="p"><from><zone><member>in1</member></zone></from><action><discard/></action></entry></rules></pbf>';
  for (const change of [{ wires: wires('<tag-allowed>100</tag-allowed>') }, { nat }, { rulebase: pbf }, { rulebase: pbf.replaceAll('pbf>', 'sdwan>') }, { ipv6: 'maybe' }, { wires: wires('<x-odd>1</x-odd>') }]) {
    const label = JSON.stringify(change);
    assert.equal(verdictOf({}, change), 'cannot-tell', label);
    assert.equal(verdictOf(change, {}), 'cannot-tell', label);
    assert.equal(verdictOf(change, change), 'same', label);
  }
  assert.equal(verdictOf({ nat: nat + nat2 }, { nat: nat2 + nat }), 'cannot-tell');
});

test('virtual wire: what is not read is never same as a plain config', () => {
  const rest = [p2, p3, p4].map((name) => wirePort(name)).join('');
  const sub = '<units><entry name="ethernet1/1.100"><tag>100</tag></entry></units>';
  const odd = [
    { ports: wirePort(p1, '', sub) + rest },
    { wires: wireEntry('left', p1, 'ethernet1/9') + wireEntry('right', p3, p4) },
    { wires: wireEntry('left', p1) + wireEntry('right', p3, p4) },
    { wires: wireEntry('left', p1, p1) + wireEntry('right', p3, p4) },
    { wires: wires() + wireEntry('third', p1, p4) },
    { wires: wireEntry('right', p3, p4) },
    { imported: [p1, p3, p4], zones: [[p1], [], [p3], [p4]] },
    { zones: [[p1], [], [p3], [p4]] },
    { wires: wires(`<multicast-firewalling><enable>maybe</enable></multicast-firewalling>`) },
    { extraZones: '<entry name="t"><network><tap><member>ethernet1/7</member></tap></network></entry>' },
    { extraZones: '<entry name="t"><network><external><member>vsys2</member></external></network></entry>' },
    { extraZones: '<entry name="t"><network><layer2><member>ethernet1/7</member></layer2></network></entry>' },
  ];
  for (const change of odd) {
    for (const rules of [WEB, ALL_ALLOW, ALL_DENY]) {
      assert.notEqual(verdictOf({ rules }, { rules, ...change }), 'same', JSON.stringify(change));
      assert.notEqual(verdictOf({ rules, ...change }, { rules }), 'same', JSON.stringify(change));
    }
  }
});

test('virtual wire: a negated list of one IP version is not trusted', () => {
  const firewall = read(wired({ rules: rule('r', { from: m('any'), to: m('any'), source: m('192.0.2.0/24') }, '<negate-source>yes</negate-source>') }));
  assert.match(firewall.stages[0].rules.at(-1).unread[0].text, /negated/);
});

test('virtual wire beside a layer 3 interface: read as before', () => {
  const firewall = read(config({ eth: wirePort(p3) + wirePort(p4), network: `<virtual-wire>${wireEntry('vw', p3, p4)}</virtual-wire>`, zones: zonesOf([[p3], [p4]]) }));
  assert.deepEqual(firewall.links.map((link) => link.name), [p1, p2]);
  assert.deepEqual(firewall.dnat, []);
  assert.deepEqual(firewall.stages[0].rules, []);
  assert.ok(firewall.notUnderstood.some((each) => each.text === 'zone in1 is a virtual-wire zone'));
});

test('virtual wire: oracle, sets and report agree', () => {
  const rules = [
    rule('web', { from: m('in1'), to: m('out1'), source: m('192.0.2.0/24'), service: m('service-https') }),
    rule('no-host', { from: m('in1'), to: m('out1'), source: m('192.0.2.5'), action: 'deny' }),
    rule('v6', { from: m('out1'), to: m('in1'), source: m('2001:db8::/32'), destination: m('any') }),
    rule('mc', { from: m('in2'), to: m('out2'), destination: m('224.0.0.0/8'), action: 'deny' }),
    rule('back', { from: m('out2'), to: m('in2') }),
  ].join('');
  const one = wired({ rules });
  const two = wired({ rules: rules.replace('192.0.2.0/24', '192.0.2.0/25'), wires: wires('', MULTICAST_ON) });
  assert.deepEqual(oracleDisagreements(one, 2000).wrong, []);
  assert.deepEqual(oracleDisagreements(two, 2000).wrong, []);
  assert.equal(firstDifference(read(one), read(one), '', 2000), null);
  assert.equal(compareFirewalls(read(one), read(one)).verdict, 'same');
  assert.notEqual(firstDifference(read(one), read(two), '', 2000), null);
  assert.equal(compareFirewalls(read(one), read(two)).verdict, 'different');
});
