// Reads a PAN-OS running config (XML) into the model.
// Anything this file cannot express becomes unread or not understood, never an ordinary match.

import { ANY4, ANY6, ReaderError, anyAddress, anyMatch, anyService, newFirewall } from '../model.js';
import { formatIp, parseIp, parsePrefix, rangeOf } from '../ip.js';
import { sharedAppName } from '../app-names.js';

// ---------------------------------------------------------------- XML

const PREDEFINED_ENTITIES = new Map([['lt', '<'], ['gt', '>'], ['amp', '&'], ['quot', '"'], ['apos', "'"]]);

function decode(text) {
  return text.replace(/&([^;&<\s]*);?/g, (whole, name) => {
    const number = /^#x([0-9a-f]+)$/i.exec(name) ?? /^#(\d+)$/.exec(name);
    const code = number ? parseInt(number[1], name[1] === 'x' || name[1] === 'X' ? 16 : 10) : null;
    if (whole.endsWith(';') && code !== null && code <= 0x10ffff) return String.fromCodePoint(code);
    if (whole.endsWith(';') && PREDEFINED_ENTITIES.has(name)) return PREDEFINED_ENTITIES.get(name);
    throw new ReaderError('This XML uses an entity that is not one of the predefined ones.');
  });
}

/** Parse one XML document, allowing plain text such as a CLI prompt around it. Returns {name, entry, children, text, line, end}. */
function parseXml(source) {
  const start = source.indexOf('<');
  if (start < 0) throw new ReaderError('This is not a PAN-OS XML config. On the CLI, run "set cli config-output-format xml" first.');
  const token = /<!--[\s\S]*?-->|<!\[CDATA\[([\s\S]*?)\]\]>|<\?[\s\S]*?\?>|<\/([^\s>]+)\s*>|<([A-Za-z_][^\s/>]*)((?:\s+[^\s=/>]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|<|[^<]+/y;
  const stack = [{ children: [], text: '' }];
  let line = 1 + (source.slice(0, start).match(/\n/g)?.length ?? 0);
  token.lastIndex = start;
  let found;
  let root = null;
  while (!root && (found = token.exec(source))) {
    const [whole, cdata, closing, opening, attributes, selfClosing] = found;
    const top = stack.at(-1);
    if (opening) {
      if (stack.length > 100) throw new ReaderError('This XML is nested too deeply to be a firewall config.');
      const named = /(?:^|\s)name\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(attributes);
      const node = { name: opening, entry: named ? decode(named[1] ?? named[2]) : null, children: [], text: '', line, end: line };
      top.children.push(node);
      if (!selfClosing) stack.push(node);
    } else if (closing) {
      if (stack.length < 2 || top.name !== closing) throw new ReaderError(`The XML is broken at line ${line}: a closing tag does not match.`);
      stack.pop().end = line;
    } else if (cdata !== undefined) top.text += cdata;
    else if (whole === '<') throw new ReaderError(`The XML is broken or uses a DOCTYPE at line ${line}.`);
    else if (!whole.startsWith('<')) top.text += decode(whole);
    line += whole.match(/\n/g)?.length ?? 0;
    if (stack.length === 1 && stack[0].children.length) [root] = stack[0].children;
  }
  if (!root) throw new ReaderError('The XML stops before its end. Was the config cut off?');
  if (source.slice(token.lastIndex).includes('<')) throw new ReaderError('There is more XML after the end of the config.');
  checkMixed(root);
  return root;
}

function checkMixed(node) {
  node.text = node.text.trim();
  if (node.text && node.children.length) throw new ReaderError(`There is stray text inside <${node.name}> near line ${node.line}.`);
  const seen = new Set();
  const names = new Set();
  const isList = node.children.some((each) => each.name === 'entry');
  for (const { name, entry, line } of node.children) {
    if (isList && (name !== 'entry' || entry === null)) throw new ReaderError(`<${node.name}> holds something that is not a named entry at line ${line}.`);
    if (name === 'entry') {
      if (names.has(entry)) throw new ReaderError(`There are two entries called ${entry} inside <${node.name}> at line ${line}.`);
      names.add(entry);
    } else if (name !== 'member') {
      if (seen.has(name)) throw new ReaderError(`<${name}> appears twice inside <${node.name}> at line ${line}.`);
      seen.add(name);
    }
  }
  node.children.forEach(checkMixed);
}

// Every look at an element is noted, so that whatever nobody looked at can be reported at the end.
// seen: this element was looked at, its children count one by one. whole: its whole content is dealt with.
const see = (node) => {
  if (node) node.seen = true;
  return node;
};
const whole = (node) => {
  if (node) node.whole = true;
  return node;
};
const child = (node, name) => see(node?.children.find((each) => each.name === name));
const at = (node, path) => path.split('/').reduce(child, node);
/** Every child, for a loop that deals with each one. */
const kids = (node) => node?.children.map(see) ?? [];
const entries = (node) => node?.children.filter((each) => each.name === 'entry' && each.entry !== null).map(see) ?? [];
const members = (node) => (node ? (node.children.length ? node.children.filter((each) => each.name === 'member').map((each) => see(each).text) : [node.text].filter(Boolean)) : []);
/** Mark the named children as having no effect on forwarded packets. */
const skip = (node, names) => {
  for (const each of node?.children ?? []) if (names.has(each.name)) whole(each);
};
/** Hand over every element under node that nobody looked at. */
function unnoticed(node, report) {
  for (const each of node.children) {
    if (each.whole || each.name === 'description' || each.name === 'comment') continue;
    if (each.seen) unnoticed(each, report);
    else report(each);
  }
}
const words = (text) => new Set(text.split(' '));
/** Canonical text of an element: the identity of a statement. */
const canon = (node) => `<${node.name}${node.entry === null ? '' : ` ${JSON.stringify(node.entry)}`}>${JSON.stringify(node.text)}${node.children.map(canon).join('')}>`;
/** An element as text for a key, without what people wrote about it. */
const wire = (node) => `<${node.name}${node.entry === null ? '' : ` ${JSON.stringify(node.entry)}`}>${JSON.stringify(node.text)}${node.children.filter((each) => each.name !== 'description' && each.name !== 'comment').map(wire).join('')}>`;
/** How an element is shown: its name and the name of its entry, never what is in it. */
const short = (node) => `${node.name}${node.entry === null ? '' : ` ${node.entry}`}${node.text || node.children.length ? ' …' : ''}`;

// ---------------------------------------------------------------- tables

const OBJECT_KINDS = ['address', 'address-group', 'service', 'service-group', 'application', 'application-group', 'application-filter', 'external-list', 'region', 'schedule'];
const RULEBASES = ['pre-rulebase', 'rulebase', 'post-rulebase'];

// Objects, profiles, logging and administrators: they cannot change which routes are learned.
const WITHOUT_LEARNING = new Set(['address', 'address-group', 'service', 'service-group', 'schedule', 'profiles', 'profile-group', 'log-settings', 'local-user-database', 'admin-role', 'reports', 'report-group', 'pdf-summary-report', 'email-scheduler']);

// Sections that do not change what happens to a forwarded packet.
const NO_EFFECT_SHARED = words('profiles profile-group log-settings ssl-decrypt server-profile certificate certificate-profile ssl-tls-service-profile local-user-database authentication-profile authentication-sequence admin-role response-page botnet tag content-preview override gateways reports report-group pdf-summary-report email-scheduler user-id-hub authentication-object');
const NO_EFFECT_VSYS = words('display-name setting profiles profile-group log-settings ssl-decrypt server-profile certificate certificate-profile ssl-tls-service-profile local-user-database authentication-profile authentication-sequence authentication-object admin-role response-page tag reports report-group pdf-summary-report email-scheduler user-id-collector user-id-agent user-id-ssl-auth ts-agent group-mapping captive-portal global-protect dns-proxy vm-info-source redistribution-agent url-admin-override threats');
const NO_EFFECT_NETWORK = words('profiles ike tunnel qos dns-proxy dhcp lldp lacp sdwan-interface-profile');
const NO_EFFECT_INTERFACE = words('mtu adjust-tcp-mss interface-management-profile netflow-profile lldp ndp-proxy arp neighbor-discovery bonjour untagged-sub-interface comment tag df-ignore decrypt-forward cluster-interconnect sdwan-link-settings');
// Interface settings that can touch a transit packet: not part of the comparison, and listed where switched on.
const INTERFACE_NOT_COMPARED = new Map(Object.entries({
  mtu: 'MTU', 'adjust-tcp-mss': 'TCP MSS adjustment', arp: 'static ARP entries', 'neighbor-discovery': 'static neighbor entries', 'ndp-proxy': 'NDP proxy', bonjour: 'Bonjour reflector',
}));
const NO_EFFECT_ZONE_NETWORK = words('zone-protection-profile log-setting enable-packet-buffer-protection net-inspection prenat-identification');

const COUNTRIES = words(('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ '
  + 'DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ '
  + 'LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW '
  + 'SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'));
const PREDEFINED_FEEDS = words('panw-known-ip-list panw-highrisk-ip-list panw-bulletproof-ip-list panw-torexit-ip-list');
const ZONE_IDENTIFICATION = words('enable-user-identification enable-device-identification user-acl device-acl');
const EVERY_DAY = ['friday', 'monday', 'saturday', 'sunday', 'thursday', 'tuesday', 'wednesday'];
/** Whether "HH:MM-HH:MM" times cover all 1440 minutes of a day; the end minute is included. */
function wholeDay(times) {
  let covered = 0;
  for (const [from, to] of times.map((each) => each.split('-').map((time) => Number(time.slice(0, 2)) * 60 + Number(time.slice(3)))).sort((a, b) => a[0] - b[0])) {
    if (from > covered) return false;
    covered = Math.max(covered, to + 1);
  }
  return covered >= 1439 + 1;
}
/** A name that is not taken yet, and takes it. */
function claim(taken, base) {
  let name = base;
  for (let i = 2; taken.has(name); i++) name = `${base} #${i}`;
  taken.add(name);
  return name;
}

/** A static route kept out of the unicast table: multicast only, or not installed. */
const notForUnicast = (route) => {
  const table = child(route, 'route-table')?.children[0];
  if (['unicast', 'multicast', 'both', 'no-install'].includes(table?.name)) whole(table);
  return ['multicast', 'no-install'].includes(table?.name);
};

const OTHER_RULEBASES = words('pbf sdwan dos qos decryption application-override authentication tunnel-inspect network-packet-broker');
const USER_KEYWORDS = words('unknown known-user pre-logon');
const PREDEFINED_SERVICES = new Map([['service-http', [[6, 80], [6, 8080]]], ['service-https', [[6, 443]]]]);
// Applications that are a protocol and nothing else, so no App-ID condition is needed.
const PROTOCOL_APPS = new Map([['ping', { protocol: 1, type: 8 }], ['ping6', { protocol: 58, type: 128 }]]);
// Applications that live on one IP protocol but still need App-ID: they never match another protocol.
const IP_APPS = new Map(Object.entries({ icmp: 1, igmp: 2, gre: 47, 'ipsec-esp': 50, 'ipsec-ah': 51, 'ipv6-icmp': 58, eigrp: 88, ospf: 89, ospfigp: 89, pim: 103, vrrp: 112 }));

// Rule fields that nothing reads because they do not change what happens to a packet.
const RULE_HARMLESS = words('tag group-tag log-start log-end log-setting profile-setting option icmp-unreachable disable-inspect qos target');
const NAT_HARMLESS = words('tag group-tag target active-active-device-binding');
const RULE_FIELDS = words('from to source destination source-user category application service action disabled description tag group-tag rule-type negate-source negate-destination log-start log-end log-setting profile-setting option icmp-unreachable disable-inspect qos target schedule');
const NARROWING = ['source-user', 'category', 'source-hip', 'destination-hip', 'hip-profiles', 'source-device', 'destination-device', 'saas-user-list', 'saas-tenant-list', 'source-imsi', 'source-imei', 'source-nw-slice'];
const NAT_FIELDS = words('from to source destination service source-translation destination-translation to-interface disabled description tag group-tag target active-active-device-binding nat-type');
const DROPS = words('deny drop reset-client reset-server reset-both');

// ---------------------------------------------------------------- reader

/**
 * Read a PAN-OS config into a Firewall.
 * context: a vsys name, or "vsys/virtual-router" when the vsys uses several virtual routers.
 * @param {string} text
 * @param {{context?: string}} [options]
 * @returns {import('../model.js').Firewall}
 */
export function readPanos(text, { context } = {}) {
  let config = parseXml(String(text).replace(/^\uFEFF/, '').replaceAll('\r\n', '\n'));
  if (config.name === 'response') config = at(config, 'result/config') ?? config;
  const devices = entries(child(config, 'devices'));
  if (config.name !== 'config' || !devices.length) throw new ReaderError('This is not a full PAN-OS device config: it has no <config><devices> section.');
  if (devices.some((each) => child(each, 'device-group') || child(each, 'template'))) {
    throw new ReaderError('This is the config of Panorama itself. Export the merged config of the one firewall instead.');
  }
  if (devices.length > 1) throw new ReaderError('This config holds several devices. Paste the config of one device.');
  const [device] = devices;

  const allVsys = entries(child(device, 'vsys'));
  const [wantedVsys, wantedRouter] = context === undefined ? [] : context.split('/');
  const names = allVsys.map((each) => each.entry);
  if (!allVsys.length) throw new ReaderError('This config has no vsys.');
  if (wantedVsys === undefined && allVsys.length > 1) throw new ReaderError('This config has several vsys. Choose one.', names);
  const vsys = wantedVsys === undefined ? allVsys[0] : allVsys.find((each) => each.entry === wantedVsys);
  if (!vsys) throw new ReaderError(`There is no vsys ${wantedVsys}.`, names);

  const firewall = newFirewall('panos');
  firewall.name = at(device, 'deviceconfig/system/hostname')?.text ?? '';

  // ---- where objects and rules live: most specific first
  const shared = child(config, 'shared');
  const pushed = child(config, 'panorama');
  const pushedShared = child(pushed, 'shared');
  const pushedVsys = entries(child(pushed, 'vsys')).find((each) => each.entry === vsys.entry);
  const scopes = [vsys, pushedVsys, pushed, shared, pushedShared].filter(Boolean);

  const objects = new Map(OBJECT_KINDS.map((kind) => [kind, new Map()]));
  for (const scope of scopes) {
    for (const kind of OBJECT_KINDS) {
      for (const each of entries(child(scope, kind))) if (!objects.get(kind).has(each.entry)) objects.get(kind).set(each.entry, each);
    }
  }
  const customCategories = new Map(scopes.flatMap((scope) => entries(at(scope, 'profiles/custom-url-category'))).map((each) => [each.entry, each]));
  const zoneNodes = new Map(entries(child(vsys, 'zone')).map((each) => [each.entry, each]));
  const network = child(device, 'network');

  // ---- everything that a name in this config can refer to, for shared keys
  const referable = new Map();
  const refer = (list) => {
    for (const each of list) referable.set(each.entry, [...(referable.get(each.entry) ?? []), each]);
  };
  const sections = (node) => (node?.children ?? []).flatMap(entries);
  for (const scope of scopes) {
    for (const kind of [...OBJECT_KINDS, 'zone', 'device-object', 'certificate-profile', 'certificate', 'group-mapping']) refer(entries(child(scope, kind)));
    for (const kind of ['user', 'user-group']) refer(entries(at(scope, `local-user-database/${kind}`)));
    for (const kind of ['profiles', 'server-profile']) child(scope, kind)?.children.forEach((section) => refer(entries(section)));
  }
  child(network, 'profiles')?.children.forEach((section) => refer(entries(section)));
  refer(entries(child(network, 'sdwan-interface-profile')));
  for (const port of sections(child(network, 'interface'))) refer([port]);
  for (const type of child(network, 'interface')?.children ?? []) {
    refer(entries(child(type, 'units')));
    for (const port of entries(type)) for (const mode of ['layer3', 'layer2', 'virtual-wire']) refer(entries(at(port, `${mode}/units`)));
  }

  const taggedBy = (filter) => [...objects.get('address').values()].filter((each) => members(child(each, 'tag')).some((tag) => filter.includes(tag)));

  /** The text of an element and of all it refers to, directly or not. Every shared key uses this. */
  const texts = new Map(); // large configs name the same things in many rules
  function deep(node) {
    if (!texts.has(node)) texts.set(node, follow(node));
    return texts.get(node);
  }
  function follow(node) {
    const found = new Map([[node, canon(node)]]);
    const add = (target) => {
      if (found.has(target)) return;
      found.set(target, canon(target));
      visit(target);
      const filter = at(target, 'dynamic/filter');
      if (filter) taggedBy(filter.text).forEach(add);
    };
    const visit = (each) => {
      // Quoted and bare words too: filters and HIP match expressions name things inside a sentence.
      const quoted = [...each.text.matchAll(/'([^']*)'|"([^"]*)"/g)].map((hit) => hit[1] ?? hit[2]);
      for (const name of [each.entry, each.text, ...quoted, ...each.text.split(/[\s()]+/)]) referable.get(name)?.forEach(add);
      each.children.forEach(visit);
    };
    visit(node);
    const filter = at(node, 'dynamic/filter');
    if (filter) taggedBy(filter.text).forEach(add);
    const [own, ...others] = found.values();
    return own + others.sort().join('');
  }
  const deepAll = (nodes) => nodes.map(deep).sort().join('');
  let allCustomApps = null;
  const customApps = () => (allCustomApps ??= deepAll([...objects.get('application').values()]));
  const unreadEntry = (line, textValue, place, node, sharedKey = true) => ({
    line, text: textValue, key: `panos:${place}:${textValue}:${deep(node)}`, shared: sharedKey,
  });
  const lost = (scope, node, place, why = short(node)) => {
    whole(node);
    firewall.notUnderstood.push({ ...unreadEntry(node.line, why, place, node), scope });
  };
  // ---- sections outside the rules
  skip(config, words('mgt-config readonly'));
  for (const each of [shared, pushed, pushedShared, vsys, pushedVsys]) skip(each, new Set([...NO_EFFECT_SHARED, ...NO_EFFECT_VSYS]));
  // Objects are checked when something uses them; an unused one changes nothing.
  for (const table of objects.values()) table.forEach(whole);
  for (const scope of [...scopes, pushedShared].filter(Boolean)) for (const kind of OBJECT_KINDS) entries(child(scope, kind)).forEach(whole);
  for (const each of [...allVsys, ...entries(child(pushed, 'vsys'))]) if (each !== vsys && each !== pushedVsys) whole(each);
  skip(device, words('plugins platform'));
  skip(child(device, 'deviceconfig'), words('system setting high-availability'));
  // Whatever else is under these three is named, not judged. Left out, with the reason:
  // hostname is the firewall's name; timezone is listed where schedules use it; panorama* only says who manages
  // the firewall, and what it pushes is read from the merged config; the listed settings get their own entry below.
  const readElsewhere = {
    system: (name) => name === 'hostname' || name === 'timezone' || name.startsWith('panorama'),
    setting: (name) => ['session', 'tcp', 'application', 'ctd'].includes(name),
    'high-availability': () => false,
  };
  const unjudged = Object.entries(readElsewhere).flatMap(([section, known]) => (at(device, `deviceconfig/${section}`)?.children ?? [])
    .filter((each) => !known(each.name)).map((each) => ({ name: `${section}/${each.name}`, line: each.line })));
  if (unjudged.length) firewall.notCompared.push({ what: `system settings: ${unjudged.map((each) => each.name).join(', ')}`, lines: [...new Set(unjudged.map((each) => each.line))] });
  const note = (node, what) => {
    if (node?.children.length) firewall.notCompared.push({ what, lines: [node.line] });
  };
  for (const each of at(device, 'deviceconfig/setting')?.children ?? []) {
    if (['session', 'tcp', 'application', 'ctd'].includes(each.name)) note(each, `device setting ${each.name}`);
  }
  const relays = entries(at(network, 'dhcp/interface')).filter((each) => each.children.some((inner) => inner.name === 'relay'));
  if (relays.length) firewall.notCompared.push({ what: 'DHCP relay', lines: relays.map((each) => each.line) });
  note(child(network, 'qos'), 'QoS on interfaces');
  for (const each of [vsys, pushedVsys]) {
    note(child(each, 'global-protect'), 'GlobalProtect');
    note(child(each, 'setting'), 'vsys settings');
  }
  const ipv6Firewalling = at(device, 'deviceconfig/setting/session/ipv6-firewalling');
  const ipv6Off = Boolean(ipv6Firewalling) && ipv6Firewalling.text !== 'yes';
  skip(network, NO_EFFECT_NETWORK);
  if (entries(child(network, 'logical-router')).length) lost('routes', child(network, 'logical-router'), 'network', 'logical router (advanced routing) is not read');

  // A vsys with virtual wires and no layer 3 link of its own. Looked at without marking, so that any other vsys is read as before.
  const find = (node, name) => node?.children.find((each) => each.name === name);
  const listIn = (node) => (node ? (node.children.length ? node.children : [node]).map((each) => each.text) : []);
  const ownNames = [
    ...listIn(find(find(find(vsys, 'import'), 'network'), 'interface')),
    ...[...zoneNodes.values()].flatMap((node) => (find(node, 'network')?.children ?? []).flatMap(listIn)),
  ];
  const portsOfType = (name) => find(find(network, 'interface'), name)?.children ?? [];
  const physical = ['ethernet', 'aggregate-ethernet'].flatMap(portsOfType);
  const routedNames = new Set([
    ...physical.filter((port) => find(port, 'layer3')).flatMap((port) => [port, ...find(find(port, 'layer3'), 'units')?.children ?? []]),
    ...['tunnel', 'vlan', 'loopback'].flatMap((name) => find(find(find(network, 'interface'), name), 'units')?.children ?? []),
  ].map((each) => each.entry));
  const wired = !ownNames.some((name) => routedNames.has(name))
    && ([...zoneNodes.values()].some((node) => listIn(find(find(node, 'network'), 'virtual-wire')).some(Boolean))
      || physical.some((port) => find(port, 'virtual-wire') && ownNames.includes(port.entry)));
  // For a wire the documentation says what this does: IPv6 crosses without a look at the rules. For layer 3 it does not say.
  const ipv6Passes = wired && ipv6Firewalling?.text === 'no';
  if (ipv6Passes) whole(ipv6Firewalling);
  else if (ipv6Off) lost('policy', ipv6Firewalling, 'session');

  const zoneOf = new Map();
  const wireZoned = new Set(); // interfaces listed in a virtual-wire zone
  for (const [zone, node] of zoneNodes) {
    skip(node, ZONE_IDENTIFICATION);
    for (const each of child(node, 'network')?.children ?? []) {
      if (each.name === 'zone-protection-profile') firewall.notCompared.push({ what: `zone protection on zone ${zone}`, lines: [each.line] });
      if (NO_EFFECT_ZONE_NETWORK.has(each.name)) whole(each);
      else if (each.name === 'layer3') members(see(each)).forEach((name) => zoneOf.set(name, zone));
      else if (wired && each.name === 'virtual-wire') {
        for (const name of members(see(each))) {
          zoneOf.set(name, zone);
          wireZoned.add(name);
        }
      }
      else if (['virtual-wire', 'layer2', 'tap', 'tunnel', 'external'].includes(each.name)) {
        if (members(see(each)).length) lost('links', each, `zone ${zone}`, `zone ${zone} is a ${each.name} zone`);
      }
    }
  }
  // Traffic a virtual wire or a VLAN forwards is not read, so everything that decides where it goes is in a blocker's key.
  // Where the wires are read, they are dealt with below, one by one.
  const unreadKinds = wired ? ['layer2'] : ['virtual-wire', 'layer2'];
  const forwards = [...zoneNodes.values()].some((node) => unreadKinds.some((kind) => members(child(child(node, 'network'), kind)).length));
  for (const name of wired ? ['vlan'] : ['virtual-wire', 'vlan']) {
    const section = child(network, name);
    if (!forwards) whole(section);
    else for (const each of section?.children ?? []) lost('links', each, `network ${name}`);
  }
  if (forwards) {
    for (const port of ['ethernet', 'aggregate-ethernet'].flatMap((name) => entries(child(child(network, 'interface'), name)))) {
      if (!child(port, 'layer3')) lost('links', port, 'switched port');
    }
  }
  for (const each of entries(at(network, 'tunnel/ipsec'))) firewall.notCompared.push({ what: `which traffic IPsec tunnel ${each.entry} encrypts`, lines: [each.line] });

  // ---- interfaces of this vsys
  skip(child(vsys, 'import'), words('visible-vsys resource dns-proxy'));
  skip(at(vsys, 'import/network'), words('virtual-wire vlan'));
  const imported = new Set([...members(at(vsys, 'import/network/interface')), ...zoneOf.keys()]);
  const routers = entries(child(network, 'virtual-router'));
  const vsysRouters = routers.filter((router) => members(child(router, 'interface')).some((name) => imported.has(name)));
  if (wantedRouter === undefined && vsysRouters.length > 1) {
    throw new ReaderError('This vsys uses several virtual routers. Choose one.', vsysRouters.map((router) => `${vsys.entry}/${router.entry}`));
  }
  const router = wantedRouter === undefined ? vsysRouters[0] : vsysRouters.find((each) => each.entry === wantedRouter);
  if (wantedRouter !== undefined && !router) throw new ReaderError(`There is no virtual router ${wantedRouter} in ${vsys.entry}.`);
  const elsewhere = new Set(vsysRouters.filter((each) => each !== router).flatMap((each) => members(child(each, 'interface'))));
  const routed = new Set(members(child(router, 'interface')));

  const learned = [];
  let byLease = false;
  const learnedFrom = []; // the elements that decide what is learned
  const addressText = (name) => at(objects.get('address').get(name), 'ip-netmask')?.text ?? name;

  const interfaces = child(network, 'interface');
  const tagOf = (node) => Number(find(node, 'tag')?.text) || null;
  /** Which wire and VLAN an interface hangs on. port: the physical or aggregate port; null for one that has no port. */
  function attachment(node, port) {
    const ethernet = find(interfaces, 'ethernet')?.children ?? [];
    const made = (parts, vlan, nodes) => ({ key: `panos:${parts}`, vlan, lines: [...new Set(nodes.map((each) => each.line))].sort((a, b) => a - b) });
    if (port) {
      const members_ = ethernet.filter((each) => find(each, 'aggregate-group')?.text === port.entry);
      const untagged = [find(port, 'layer3'), node].map((each) => find(each, 'untagged-sub-interface')).filter(Boolean);
      const own = node === port ? '' : `${node.entry} tag ${find(node, 'tag')?.text ?? ''}`;
      return made(`port ${port.entry} ${own} ${untagged.map(wire).join('')}${members_.map(wire).sort().join('')}`, node === port ? null : tagOf(node), [node, port, ...members_]);
    }
    const vlans = (find(network, 'vlan')?.children ?? []).filter((each) => find(find(each, 'virtual-interface'), 'interface')?.text === node.entry);
    if (!vlans.length) return null;
    const ports = vlans.flatMap((each) => find(each, 'interface')?.children.map((member) => member.text) ?? []).flatMap((name) => referable.get(name) ?? []);
    const tags = new Set(ports.map(tagOf));
    return made(`vlan ${vlans.map(wire).sort().join('')}${ports.map(wire).sort().join('')}`, tags.size === 1 ? [...tags][0] : null, [node, ...vlans, ...ports]);
  }

  function noteInterface(node, name) {
    const what = INTERFACE_NOT_COMPARED.get(node.name);
    const enable = node.children.find((each) => each.name === 'enable' || each.name === 'enabled');
    // Neighbor discovery matters for its static entries only; the rest is router advertisement.
    if (!what || enable?.text === 'no' || (node.name === 'neighbor-discovery' && !node.children.some((each) => each.name === 'neighbor' && each.children.length))) return;
    firewall.notCompared.push({ what: `${what} on ${name}`, lines: [node.line] });
  }

  const managementLines = []; // lines that put a management profile on an interface
  function addLink(node, layer3, kind, down, port = null) {
    const name = node.entry;
    // An interface of another virtual router is read when that router is compared.
    if (elsewhere.has(name)) return unused(layer3);
    if (firewall.links.some((link) => link.name === name)) return;
    const link = { name, zone: zoneOf.get(name) ?? null, kind, addresses: [], dynamicAddress: false, enabled: !down, lines: [node.line] };
    // PAN-OS drops IPv6 that arrives where it is not enabled. With IPv6 firewalling off globally, the docs do not say.
    link.carries = { 6: at(layer3, 'ipv6/enabled')?.text === 'yes' && (ipv6Off ? null : true) };
    const hung = attachment(node, port);
    if (hung) link.attachment = hung;
    firewall.links.push(link);
    const place = `interface ${name}`;
    const tag = child(node, 'tag')?.text;
    if (tag) firewall.notCompared.push({ what: `VLAN tag of ${name}`, lines: [node.line] });
    const address = (each) => {
      const prefix = parsePrefix(addressText(each.entry));
      if (prefix) link.addresses.push(prefix);
      else lost('links', each, place, `address ${each.entry} on ${name}`);
      skip(each, words('advertise anycast'));
      if (child(each, 'enable-on-interface')?.text === 'no') link.addresses.pop();
    };
    for (const each of kids(layer3)) {
      noteInterface(each, name);
      if (each.name === 'interface-management-profile' && each.text) managementLines.push(each.line);
      if (NO_EFFECT_INTERFACE.has(each.name)) whole(each);
      else if (each.name === 'ip') entries(each).forEach(address);
      else if (each.name === 'ipv6') {
        skip(each, words('interface-id neighbor-discovery'));
        for (const inner of each.children) if (inner.name === 'neighbor-discovery') noteInterface(inner, name);
        if (child(each, 'enabled')?.text === 'yes') entries(child(each, 'address')).forEach(address);
        else whole(child(each, 'address'));
      } else if (each.name === 'dhcp-client' || each.name === 'pppoe') {
        whole(each);
        if (child(each, 'enable')?.text === 'no') continue;
        link.dynamicAddress = true;
        if (child(each, 'create-default-route')?.text !== 'no') {
          learned.push(`${each.name} on ${name}`);
          byLease = true;
          learnedFrom.push(each);
        }
      } else if (each.name !== 'units' && each.name !== 'tag') lost('links', each, place);
    }
    if (link.enabled && !routed.has(name)) lost('links', node, 'unrouted', `interface ${name} is in no virtual router`);
  }

  const wirePorts = new Map(); // interface name -> its port, for the ports in virtual-wire mode
  function addWireLink(port, mode) {
    const name = port.entry;
    const down = child(port, 'link-state')?.text === 'down';
    const link = { name, zone: zoneOf.get(name) ?? null, kind: 'port', addresses: [], dynamicAddress: false, enabled: !down, lines: [port.line] };
    link.attachment = attachment(port, port);
    firewall.links.push(link);
    wirePorts.set(name, port);
    for (const each of see(mode).children) {
      if (each.name === 'lldp' || each.name === 'netflow-profile') whole(each);
      else if (each.name !== 'units') lost('links', each, `interface ${name}`);
      else if (entries(see(each)).length) lost('links', each, `interface ${name}`, `subinterfaces of ${name}`);
      else whole(each);
    }
  }

  // A port that is not part of this vsys, or not a layer 3 one, has nothing to read.
  const unused = (port) => {
    for (const each of port?.children ?? []) if (each.name !== 'units') whole(each);
  };
  for (const name of ['ethernet', 'aggregate-ethernet']) {
    for (const port of entries(child(interfaces, name))) {
      const wireMode = wired ? child(port, 'virtual-wire') : undefined;
      if (wireMode && imported.has(port.entry)) {
        addWireLink(port, wireMode);
        continue;
      }
      const layer3 = child(port, 'layer3');
      const down = child(port, 'link-state')?.text === 'down';
      const units = entries(child(layer3, 'units'));
      for (const unit of units) {
        if (imported.has(unit.entry)) addLink(unit, unit, 'port', down, port);
        else whole(unit);
      }
      if (layer3 && imported.has(port.entry)) addLink(port, layer3, 'port', down, port);
      else if (layer3) unused(layer3);
      else if (imported.has(port.entry)) lost('links', port, 'interface', `interface ${port.entry} is not a layer 3 interface`);
      else whole(port);
    }
  }
  for (const name of ['tunnel', 'vlan', 'loopback']) {
    const type = child(interfaces, name);
    skip(type, NO_EFFECT_INTERFACE);
    for (const unit of entries(child(type, 'units'))) {
      if (imported.has(unit.entry)) addLink(unit, unit, name === 'tunnel' ? 'tunnel' : 'port', false);
      else whole(unit);
    }
  }
  if (managementLines.length) firewall.notCompared.push({ what: 'traffic to the firewall itself (interface-management-profile)', lines: managementLines });
  if (!firewall.links.length) throw new ReaderError('No layer 3 interface and no virtual wire was found for this vsys, so there is nothing to compare.');
  const linkNames = new Set(firewall.links.map((link) => link.name));
  for (const name of zoneOf.keys()) if (!linkNames.has(name) && !elsewhere.has(name)) lost('links', zoneNodes.get(zoneOf.get(name)), 'zone', `interface ${name} of a zone was not read`);

  // ---- virtual wires: what arrives on one end leaves by the other, with no route lookup
  const passes = []; // what crosses a wire without a look at the security rules
  const wires = wired ? entries(child(network, 'virtual-wire')) : [];
  const endsOf = new Map(wires.map((each) => [each, ['interface1', 'interface2'].map((name) => child(each, name)?.text)]));
  const wiresOn = new Map();
  for (const name of [...endsOf.values()].flat()) wiresOn.set(name, (wiresOn.get(name) ?? 0) + 1);
  const hasUnits = (port) => entries(at(port, 'virtual-wire/units')).length > 0;
  for (const [wireNode, ends] of endsOf) {
    // A wire of another vsys.
    if (!ends.some((name) => imported.has(name))) {
      whole(wireNode);
      continue;
    }
    if (ends[0] === ends[1] || !ends.every((name) => wirePorts.has(name) && wiresOn.get(name) === 1 && !hasUnits(wirePorts.get(name)))) {
      lost('links', wireNode, 'virtual wire', `virtual wire ${wireNode.entry}: an interface is missing, is not a virtual-wire port of this vsys, is in two wires or has subinterfaces`);
      continue;
    }
    // The wire's name is in no key and no text of a key, so that renaming a wire changes nothing.
    const place = `virtual wire between ${[...ends].sort().join(' and ')}`;
    if (!ends.every((name) => wireZoned.has(name))) lost('links', wireNode, place, `an interface of the ${place} is in no virtual-wire zone`);
    let multicastJudged = false;
    for (const each of wireNode.children) {
      if (each.name === 'interface1' || each.name === 'interface2' || each.name === 'link-state-pass-through') whole(each);
      else if (each.name === 'tag-allowed') {
        if (each.text === '0' && !each.children.length) whole(each);
        else lost('links', each, place, `tag-allowed … on the ${place}`);
      } else if (each.name === 'multicast-firewalling') {
        const [enable, ...more] = see(each).children;
        if (!more.length && (!enable || (enable.name === 'enable' && ['yes', 'no'].includes(enable.text)))) {
          multicastJudged = enable?.text === 'yes';
          whole(each);
        } else lost('links', each, place, `multicast-firewalling … on the ${place}`);
      } else if (each.name !== 'description' && each.name !== 'comment') lost('links', each, place);
    }
    const lines = [wireNode.line, wireNode.end];
    for (const [from, to] of [ends, [ends[1], ends[0]]]) {
      for (const family of [4, 6]) {
        firewall.dnat.push({
          name: `virtual wire ${wireNode.entry}: from ${from} IPv${family}`, lines, in: [from], originalOut: 'any',
          match: anyMatch(), family, map: [], ports: [], forcesOut: to, unread: [],
        });
      }
    }
    const pass = (what, match) => passes.push({
      name: `virtual wire ${wireNode.entry}: ${what}`, lines, in: [...ends], out: [...ends], match, action: 'permit', snat: null, unread: [], builtIn: true,
    });
    // Unless multicast firewalling is on, multicast crosses without a look at the security rules. So does IPv6 with IPv6 firewalling off.
    if (!multicastJudged) {
      const groups = ['224.0.0.0/4', 'ff00::/8'].map((each) => rangeOf(parsePrefix(each)));
      pass('multicast', { ...anyMatch(), destination: { ranges: groups, conditions: [], negated: false } });
    }
    if (ipv6Passes) pass('IPv6', { ...anyMatch(), families: [6] });
    whole(wireNode);
  }
  // A packet that arrives on a port in no wire is dropped. That is from the documentation alone, so it is also reported.
  for (const [name, port] of wirePorts) {
    if (!wiresOn.has(name)) lost('links', port, 'interface', `interface ${name} is in no virtual wire`);
  }

  // ---- routes
  // Other routers are compared on their own; what reaches across is reported below.
  for (const each of routers) if (each !== router) whole(each);
  skip(router, words('multicast admin-dists ecmp'));
  const multicast = child(router, 'multicast');
  if (multicast?.children.some((each) => each.name === 'enable' && each.text === 'yes')) firewall.notCompared.push({ what: 'multicast routing', lines: [multicast.line] });
  for (const protocol of kids(child(router, 'protocol')).map(whole)) {
    if (protocol.name === 'redist-profile' || protocol.name === 'redist-profile-ipv6') continue;
    if (child(protocol, 'enable')?.text !== 'no') learned.push(protocol.name);
  }
  const satellites = entries(at(network, 'tunnel/global-protect-satellite'));
  if (satellites.length) learned.push('GlobalProtect satellite');
  firewall.learnsRoutes = { yes: learned.length > 0, why: learned.join(', '), key: '', lines: [], byLease };
  if (learned.length) {
    learnedFrom.push(...[child(router, 'protocol'), child(router, 'admin-dists'), ...satellites].filter(Boolean));
    // Far too many things can change what is learned to list them: the key is the whole config but what surely cannot.
    const scopeNodes = new Set([...scopes, pushedShared, ...allVsys, ...entries(child(pushed, 'vsys'))]);
    const surelyNot = (parent, node) => node.name === 'comment' || node.name === 'description'
      || (scopeNodes.has(parent) && WITHOUT_LEARNING.has(node.name))
      || (parent.name.endsWith('rulebase') && ['security', 'nat', 'default-security-rules'].includes(node.name))
      || (parent === config && (node.name === 'mgt-config' || node.name === 'readonly'))
      || (parent.name === 'system' && node.name === 'hostname');
    // An object that a remaining element names, such as an address of a peer, comes back.
    const back = new Map();
    const text = (node) => {
      for (const name of [node.entry, node.text]) {
        for (const kind of ['address', 'address-group', 'service', 'service-group', 'schedule']) {
          const object = objects.get(kind).get(name);
          if (!object || back.has(object)) continue;
          back.set(object, '');
          back.set(object, `${kind} ${text(object)}`);
        }
      }
      const inner = node.children.filter((each) => !surelyNot(node, each)).map(text).join('');
      return `<${node.name}${node.entry === null ? '' : ` ${JSON.stringify(node.entry)}`}>${JSON.stringify(node.text)}${inner}>`;
    };
    const all = text(config);
    firewall.learnsRoutes.key = `panos:${all}${[...back.values()].sort().join('')}`;
    const lines = learnedFrom.flatMap((node) => Array.from({ length: node.end - node.line + 1 }, (_, i) => node.line + i));
    firewall.learnsRoutes.lines = [...new Set(lines)].sort((a, b) => a - b);
  }

  const linkFor = (ip) => firewall.links.find((link) => link.addresses.some((prefix) => {
    const range = rangeOf(prefix);
    return prefix.family === ip.family && ip.value >= range.low && ip.value <= range.high;
  }))?.name;
  const routeEntry = new Map();
  for (const [table, family] of [['ip', 4], ['ipv6', 6]]) {
    for (const each of entries(at(router, `routing-table/${table}/static-route`))) {
      const place = `route ${each.entry}`;
      if (notForUnicast(each) || at(each, 'nexthop/next-vr')) {
        whole(each);
        continue;
      }
      skip(each, words('bfd'));
      const bfd = child(each, 'bfd')?.children.find((inner) => inner.name === 'profile');
      if (bfd && bfd.text !== 'None') firewall.notCompared.push({ what: `BFD on route ${each.entry}`, lines: [each.line] });
      whole(child(each, 'path-monitor'));
      if (at(each, 'path-monitor/enable')?.text === 'yes') firewall.notCompared.push({ what: `path monitoring of route ${each.entry}`, lines: [each.line] });
      const prefix = parsePrefix(addressText(child(each, 'destination')?.text));
      const hop = see(child(each, 'nexthop')?.children[0]);
      const nextHop = hop && ['ip-address', 'ipv6-address'].includes(hop.name) ? parseIp(addressText(hop.text).split('/')[0]) : null;
      const drop = hop?.name === 'discard';
      const out = drop ? 'drop' : child(each, 'interface')?.text ?? (nextHop ? linkFor(nextHop) : undefined);
      const number = (node) => {
        const value = Number(node?.text ?? 10);
        if (Number.isInteger(value)) return value;
        lost('routes', node, place, `${node.name} … of static route ${each.entry}`);
        return 10;
      };
      const distance = number(child(each, 'admin-dist') ?? at(router, `admin-dists/${family === 4 ? 'static' : 'static-ipv6'}`) ?? undefined);
      const metric = number(child(each, 'metric'));
      if (prefix?.family !== family || (hop && !nextHop && !drop) || (out !== 'drop' && !linkNames.has(out))) {
        lost('routes', each, 'static-route', `static route ${each.entry}`);
        continue;
      }
      firewall.routes.push({
        family, prefix, out, nextHop: nextHop ? formatIp(nextHop) : null,
        preference: distance * 65536 + metric, lines: [each.line, each.end],
      });
      routeEntry.set(firewall.routes.at(-1), each.entry);
    }
  }

  const sharing = router?.children.find((each) => each.name === 'ecmp');
  firewall.tieKey = `panos:${sharing?.children.some((each) => each.name === 'enable' && each.text === 'yes') ? wire(sharing) : 'off'}`;

  // With ECMP on, a tie is shared between the routes; off, one of them is used. Without a tie it changes nothing.
  const ecmp = child(router, 'ecmp');
  if (child(ecmp, 'enable')?.text === 'yes') {
    const paths = new Map();
    const routeNames = new Map();
    for (const route of firewall.routes) {
      const id = `${route.family} ${rangeOf(route.prefix).low}/${route.prefix.length} ${route.preference}`;
      paths.set(id, (paths.get(id) ?? new Set()).add(`${route.out} ${route.nextHop}`));
      routeNames.set(id, (routeNames.get(id) ?? new Set()).add(routeEntry.get(route)));
    }
    const tied = [...paths].filter(([, set]) => set.size > 1).map(([id, set]) => `${id}: ${[...set].sort().join(', ')}`).sort();
    // The tied paths are values, so they go into the key only; the text names the routes.
    const who = [...paths].filter(([, set]) => set.size > 1).flatMap(([id]) => [...routeNames.get(id)]).sort().join(', ');
    if (tied.length) lost('routes', ecmp, `ecmp:${tied.join('; ')}`, `ECMP over equal-cost routes of ${who}`);
  }

  // ---- addresses, services, applications
  // real: true for some traffic and false for other traffic, independently of the other such conditions.
  const condition = (key, label, line, { assumption = false, real = false } = {}) => ({ key, label, shared: true, assumption, lines: [line], ...(real && { real }) });

  /** A name or literal in an address list: adds ranges and conditions to out, or a problem. */
  function address(name, line, out, problems, seen = new Set()) {
    const object = objects.get('address').get(name);
    const group = objects.get('address-group').get(name);
    const feed = objects.get('external-list').get(name);
    const region = objects.get('region').get(name);
    // Which kind wins when two share a name is not documented.
    if ([object, group, feed, region].filter(Boolean).length > 1) return problems.push({ why: `${name} is defined as more than one kind of object` });
    if (object) {
      const kinds = object.children.filter((each) => !['description', 'tag'].includes(each.name));
      const [value] = kinds;
      if (kinds.length !== 1 || value.children.length) return problems.push({ why: `address ${name} has a statement that is not understood` });
      if (value.name === 'fqdn') {
        const host = value.text.toLowerCase().replace(/\.$/, '');
        return out.conditions.push(condition(`fqdn:${host}`, `fqdn ${host}`, line, { assumption: true, real: true }));
      }
      if (value.name === 'ip-wildcard') return out.conditions.push(condition(`panos:wildcard:${value.text}`, `wildcard address ${value.text}`, line));
      if ((value.name === 'ip-netmask' || value.name === 'ip-range') && literal(value.text, out)) return null;
      return problems.push({ why: `address ${name} cannot be read` });
    }
    if (group) {
      if (seen.has(name)) return problems.push({ why: `address group ${name} contains itself` });
      seen.add(name);
      for (const each of group.children) if (!['static', 'dynamic', 'description', 'tag'].includes(each.name)) problems.push({ why: `address group ${name} has a statement that is not understood` });
      const filter = at(group, 'dynamic/filter');
      if (filter && group.children.some((each) => each.name === 'dynamic' && each.children.length > 1)) problems.push({ why: `address group ${name} has a statement that is not understood` });
      if (filter) {
        // Tags can also be registered at run time, so even the configured members are not the whole group.
        out.conditions.push(condition(`panos:dynamic-group:${filter.text}:${deepAll(taggedBy(filter.text))}`, `dynamic address group ${name}`, line));
      } else if (child(group, 'static')?.children.every((each) => each.name === 'member')) members(child(group, 'static')).forEach((each) => address(each, line, out, problems, seen));
      else problems.push({ why: `address group ${name} has no members that can be read` });
      return seen.delete(name);
    }
    if (feed) return out.conditions.push(condition(`panos:feed:${deep(feed)}`, `external list ${name}`, line, { real: true }));
    if (region) {
      if (region.children.some((each) => !['address', 'geo-location'].includes(each.name))) problems.push({ why: `region ${name} has a statement that is not understood` });
      const listed = members(child(region, 'address'));
      if (listed.length && listed.every((each) => literal(each, out))) return null;
      return out.conditions.push(condition(`panos:region:${deep(region)}`, `region ${name}`, line));
    }
    if (literal(name, out)) return null;
    if (COUNTRIES.has(name)) return out.conditions.push(condition(`panos:geography:${name}`, `region ${name}`, line, { real: true }));
    if (PREDEFINED_FEEDS.has(name)) return out.conditions.push(condition(`panos:feed:${name}`, `predefined list ${name}`, line, { real: true }));
    return problems.push({ why: `${name} is not defined`, missing: true });
  }

  function literal(value, out) {
    const [from, to, extra] = value.split('-');
    if (to === undefined) {
      const prefix = parsePrefix(value);
      return prefix ? Boolean(out.ranges.push(rangeOf(prefix))) : false;
    }
    const low = parseIp(from);
    const high = parseIp(to);
    if (extra !== undefined || !low || !high || low.family !== high.family || low.value > high.value) return false;
    return Boolean(out.ranges.push({ family: low.family, low: low.value, high: high.value }));
  }

  function addressList(list, line, problems) {
    if (list.length === 1 && list[0] === 'any') return anyAddress();
    const out = { ranges: [], conditions: [], negated: false };
    list.forEach((name) => address(name, line, out, problems));
    if (!list.length) problems.push({ why: 'an address list is empty' });
    return out;
  }

  const portList = (textValue) => textValue.split(',').map((part) => {
    const hit = /^\s*(\d+)(?:-(\d+))?\s*$/.exec(part);
    const range = hit && [Number(hit[1]), Number(hit[2] ?? hit[1])];
    return range && range[0] <= range[1] && range[1] <= 65535 ? range : null;
  });

  function service(name, terms, problems, seen = new Set()) {
    const object = objects.get('service').get(name);
    const group = objects.get('service-group').get(name);
    if (object && group) return problems.push({ why: `${name} is both a service and a service group` });
    if (object) {
      const protocol = child(object, 'protocol');
      const [body] = protocol?.children ?? [];
      const number = new Map([['tcp', 6], ['udp', 17], ['sctp', 132]]).get(body?.name);
      const known = object.children.every((each) => ['protocol', 'description', 'tag'].includes(each.name))
        && number && protocol.children.length === 1 && body.children.every((each) => ['port', 'source-port', 'override'].includes(each.name));
      const destination = known && child(body, 'port') ? portList(child(body, 'port').text) : [null];
      const source = known && child(body, 'source-port') ? portList(child(body, 'source-port').text) : [null];
      if (!known || (child(body, 'port') === undefined) || destination.includes(null) || (child(body, 'source-port') && source.includes(null))) {
        return problems.push({ why: `service ${name} cannot be read` });
      }
      for (const destinationPorts of destination) for (const sourcePorts of source) terms.push({ protocol: number, sourcePorts, destinationPorts, icmp: null });
      return null;
    }
    if (group) {
      if (seen.has(name)) return problems.push({ why: `service group ${name} contains itself` });
      seen.add(name);
      if (group.children.some((each) => !['members', 'tag', 'description'].includes(each.name)) || child(group, 'members')?.children.some((each) => each.name !== 'member')) problems.push({ why: `service group ${name} has a statement that is not understood` });
      members(child(group, 'members')).forEach((each) => service(each, terms, problems, seen));
      return seen.delete(name);
    }
    if (PREDEFINED_SERVICES.has(name)) {
      return PREDEFINED_SERVICES.get(name).forEach(([protocol, port]) => terms.push({ protocol, sourcePorts: null, destinationPorts: [port, port], icmp: null }));
    }
    return problems.push({ why: `service ${name} is not defined`, missing: true });
  }

  /** Flatten application groups into [{name, condition}]. */
  function application(name, line, out, problems, seen = new Set()) {
    const group = objects.get('application-group').get(name);
    const filter = objects.get('application-filter').get(name);
    const custom = objects.get('application').get(name);
    if ([group, filter, custom].filter(Boolean).length > 1) return problems.push({ why: `${name} is defined as more than one kind of application` });
    if (group) {
      if (seen.has(name)) return problems.push({ why: `application group ${name} contains itself` });
      seen.add(name);
      members(child(group, 'members') ?? group).forEach((each) => application(each, line, out, problems, seen));
      return seen.delete(name);
    }
    if (filter) return out.push({ name, condition: condition(`panos:application-filter:${deep(filter)}${customApps()}`, `application filter ${name}`, line) });
    if (custom) return out.push({ name, condition: condition(`panos:custom-app:${deep(custom)}`, `custom application ${name}`, line) });
    const common = sharedAppName('panos', name);
    const only = IP_APPS.get(name);
    return out.push({
      name, protocol: PROTOCOL_APPS.get(name), only,
      // Whether a packet of that protocol can be anything else is not known, so it is not called real.
      condition: condition(common ? `app:${common}` : `panos:app:${name}`, `application ${name}`, line, { assumption: Boolean(common), real: !only }),
    });
  }

  function schedule(name, line, problems) {
    const type = child(objects.get('schedule').get(name), 'schedule-type');
    const once = at(type, 'recurring') ? null : child(type, 'non-recurring');
    const daily = at(type, 'recurring/daily');
    const weekly = at(type, 'recurring/weekly');
    const times = (node) => members(node).sort().join(',');
    if (daily && wholeDay(members(daily))) return null;
    if (weekly && EVERY_DAY.every((day) => wholeDay(members(child(weekly, day))))) return null;
    const shape = (node) => node.children.every((each) => each.name === 'member' && !each.children.length);
    const timed = weekly ? weekly.children.every((day) => EVERY_DAY.includes(day.name) && shape(day)) : shape(daily ?? once ?? { children: [] });
    const kinds = child(objects.get('schedule').get(name), 'schedule-type');
    if (!timed || kinds?.children.length > 1 || at(type, 'recurring')?.children.length > 1
      || objects.get('schedule').get(name)?.children.some((each) => !['schedule-type', 'description'].includes(each.name))) {
      problems.push({ why: `schedule ${name} has a statement that is not understood` });
    }
    let content = null;
    if (once) content = `once=${times(once)}`;
    else if (daily) content = `daily=${times(daily)}`;
    else if (weekly) content = `weekly ${weekly.children.map((day) => `${day.name}=${times(day)}`).sort().join(';')}`;
    if (content === null) {
      problems.push({ why: `schedule ${name} cannot be read`, missing: !objects.get('schedule').has(name) });
      return null;
    }
    // Clocks and time zones may differ between two firewalls.
    const recurs = (daily && members(daily).length > 0) || (weekly && weekly.children.some((day) => members(day).length > 0));
    return condition(`schedule:${content}`, `schedule ${name}`, line, { assumption: true, real: Boolean(recurs) });
  }

  // ---- rules in evaluation order
  function collect(type) {
    const order = [
      ['pre', [shared, pushedShared, pushed, pushedVsys, vsys], 'pre-rulebase'],
      ['local', [pushedVsys, vsys], 'rulebase'],
      ['post', [vsys, pushedVsys, pushed, pushedShared, shared], 'post-rulebase'],
    ];
    const found = order.flatMap(([where, list, book]) => list.flatMap((scope) => {
      const container = at(scope, `${book}/${type}/rules`);
      return entries(container);
    }).map((node) => ({ node, where })));
    const used = new Map();
    for (const { node } of found) used.set(node.entry, (used.get(node.entry) ?? 0) + 1);
    const taken = new Set();
    return found.map(({ node, where }) => ({ node, name: claim(taken, used.get(node.entry) > 1 ? `${node.entry} (${where})` : node.entry) }));
  }

  const zoneLinks = new Map([...zoneNodes.keys()].map((zone) => [zone, firewall.links.filter((link) => link.zone === zone).map((link) => link.name)]));
  const unzoned = firewall.links.filter((link) => link.zone === null).map((link) => link.name);
  const allLinks = () => (unzoned.length ? firewall.links.filter((link) => link.zone !== null).map((link) => link.name) : 'any');
  const linksOf = (zones, problems) => {
    if (zones.includes('any')) return allLinks();
    for (const zone of zones) if (!zoneLinks.has(zone)) problems.push({ why: `zone ${zone} is not defined`, missing: true });
    if (!zones.length) problems.push({ why: 'a zone list is missing' });
    return [...new Set(zones.flatMap((zone) => zoneLinks.get(zone) ?? []))];
  };
  const flag = (node, field, problems) => {
    const value = child(node, field)?.text ?? 'no';
    if (value !== 'yes' && value !== 'no') problems.push({ why: `${field} …` });
    return value === 'yes';
  };
  const unknownFields = (node, known, problems) => {
    for (const each of node.children) {
      if (known.has(each.name)) continue;
      problems.push({ why: short(each) });
      whole(each);
    }
  };
  /** Whatever in a rule nothing looked at marks the rule. */
  const unreadRest = (node, harmless, problems) => {
    skip(node, harmless);
    unnoticed(node, (each) => problems.push({ why: short(each) }));
    whole(node);
  };
  // A list element holds members only; anything else in it would otherwise be skipped in silence.
  const memberLists = (node, fields, problems) => {
    for (const field of fields) unknownFields(child(node, field) ?? { children: [] }, words('member'), problems);
  };
  // ---- what lies outside the chosen router: other virtual routers, and other vsys behind external zones
  const otherRouters = vsysRouters.filter((each) => each !== router);
  const awayLines = new Map(otherRouters.map((each) => [`virtual router ${each.entry}`, [each.line]]));
  const zoneAway = new Map();
  for (const [zone, node] of zoneNodes) {
    const external = members(at(node, 'network/external')).length > 0;
    if (external) awayLines.set(`external zone ${zone}`, [node.line]);
    zoneAway.set(zone, [
      ...otherRouters.filter((each) => members(child(each, 'interface')).some((name) => zoneOf.get(name) === zone)).map((each) => `virtual router ${each.entry}`),
      ...(external ? [`external zone ${zone}`] : []),
    ]);
  }
  /** Where a zone list reaches: inside the chosen router, and which places outside it. */
  const reach = (zones) => {
    if (zones.includes('any')) return { inside: true, away: [...awayLines.keys()] };
    return { inside: zones.some((zone) => zoneLinks.get(zone)?.length), away: zones.flatMap((zone) => zoneAway.get(zone) ?? []) };
  };
  const crossed = new Map();
  /**
   * Record a rule that reaches outside the chosen router. ends: [from, to] reaches, one pair per way the rule can match.
   * Returns whether any part of the rule lies inside.
   */
  function place(node, kind, scope, ends) {
    const crosses = ends.some(([from, to]) => (from.inside && to.away.length) || (to.inside && from.away.length));
    const inside = crosses || ends.some(([from, to]) => from.inside && to.inside);
    const away = new Set(ends.flatMap(([from, to]) => [...from.away, ...to.away]));
    if (crosses) {
      // The position is part of the key, so that swapping two such rules does not look the same.
      const position = (crossed.get(kind) ?? 0) + 1;
      crossed.set(kind, position);
      lost(scope, node, `${kind} ${position} between routers`, `${kind} rule ${node.entry} also matches traffic to or from another virtual router or vsys`);
    } else if (!inside) away.forEach((name) => awayLines.get(name).push(node.line));
    return inside || !away.size;
  }
  const unreadList = (node, place_, problems) => problems.map(({ why, missing }) => unreadEntry(node.line, why, place_, node, !missing));

  // Group membership is defined here (and in the directory), so it is part of what "user x" means.
  const groupDefinitions = deepAll(scopes.flatMap((scope) => [child(scope, 'group-mapping'), child(scope, 'local-user-database')]).filter(Boolean));
  /** The User-ID and Device-ID settings of the zones a rule sees. Without them there is no mapping to match. */
  const identification = (zones) => [...zoneNodes].filter(([zone]) => zones.includes(zone) || zones.includes('any'))
    .flatMap(([zone, node]) => [...node.children, ...node.children.flatMap((each) => each.children)].filter((each) => ZONE_IDENTIFICATION.has(each.name) || each.name === 'prenat-identification').map((each) => `${zone}${deep(each)}`)).sort().join('');

  const hipNames = new Set(scopes.flatMap((scope) => [...entries(at(scope, 'profiles/hip-objects')), ...entries(at(scope, 'profiles/hip-profiles'))]).map((each) => each.entry));
  const usedSchedules = new Set();

  const ruleNames = new Set();
  const rules = passes.map((each) => ({ ...each, name: claim(ruleNames, each.name) }));
  for (const { node, name } of collect('security')) {
    if (child(node, 'disabled')?.text === 'yes') {
      whole(node);
      continue;
    }
    const problems = [];
    const { line } = node;
    unknownFields(node, new Set([...RULE_FIELDS, ...NARROWING]), problems);
    for (const field of ['from', 'to', 'source', 'destination', 'application', 'service', 'action']) if (!child(node, field)) problems.push({ why: `${field} is missing` });
    flag(node, 'disabled', problems);
    memberLists(node, ['from', 'to', 'source', 'destination', 'application', 'service', ...NARROWING], problems);
    for (const field of ['application', 'service', ...NARROWING]) {
      const list = members(child(node, field));
      if (child(node, field) && !list.length && (field === 'application' || field === 'service')) problems.push({ why: `the ${field} list is empty` });
      if (list.length > 1 && list.includes('any')) problems.push({ why: `${field} lists any beside other values` });
    }
    const match = anyMatch();
    match.source = addressList(members(child(node, 'source')), line, problems);
    match.destination = addressList(members(child(node, 'destination')), line, problems);
    match.source.negated = flag(node, 'negate-source', problems);
    match.destination.negated = flag(node, 'negate-destination', problems);
    for (const list of [match.source, match.destination]) {
      // Whether a negated list of one IP version matches the other version is not documented.
      const families = new Set(list.ranges.map((range) => range.family));
      // A virtual wire has no addresses and carries both versions.
      const inUse = wired ? [{ family: 4 }, { family: 6 }] : [...firewall.links.flatMap((link) => link.addresses), ...firewall.routes];
      if (list.negated && families.size < 2 && inUse.some((each) => !families.has(each.family))) {
        problems.push({ why: 'negated address list with only one IP version' });
      }
    }

    const zones = [...members(child(node, 'from')), ...members(child(node, 'to'))];
    for (const field of NARROWING) {
      const values = members(child(node, field)).filter((value) => value !== 'any');
      if (!values.length) continue;
      match.conditions.push(values.map((value) => {
        if (field === 'source-user') {
          // A named user can be matched only where the source zone identifies users; the keywords are not independent of each other.
          const from = members(child(node, 'from'));
          const mapped = (from.includes('any') ? [...zoneNodes.keys()] : from).every((zone) => child(zoneNodes.get(zone), 'enable-user-identification')?.text === 'yes');
          const real = mapped && !USER_KEYWORDS.has(value);
          return condition(`panos:user:${value}${groupDefinitions}${identification(zones)}`, `user ${value}`, line, { real });
        }
        if (field === 'category') {
          const own = customCategories.get(value) ?? objects.get('external-list').get(value);
          const listed = customCategories.get(value);
          const empty = Boolean(listed) && !members(child(listed, 'list')).length;
          return condition(`panos:url-category:${own ? deep(own) : value}`, `URL category ${value}`, line, { real: !empty });
        }
        const hip = field.includes('hip');
        if (hip && value !== 'no-hip' && !hipNames.has(value)) problems.push({ why: `HIP profile ${value} is not defined`, missing: true });
        let definition = referable.has(value) ? deepAll(referable.get(value)) : '';
        // HIP and device matches need the same per-zone mapping as users do.
        if (hip || field.includes('device')) definition += identification(zones);
        return condition(`panos:${field}:${value}${definition}`, `${field} ${value}`, line);
      }));
    }
    if (child(node, 'schedule')) {
      usedSchedules.add(child(node, 'schedule').text);
      const when = schedule(child(node, 'schedule').text, line, problems);
      if (when) match.conditions.push([when]);
    }

    const apps = [];
    const appNames = members(child(node, 'application'));
    if (!appNames.includes('any')) appNames.forEach((each) => application(each, line, apps, problems));
    const services = members(child(node, 'service'));
    const byDefault = services.length === 1 && services[0] === 'application-default';
    let listed = anyService().terms;
    if (!byDefault && !services.includes('any')) {
      listed = [];
      services.forEach((each) => service(each, listed, problems));
    }
    // Ping and applications of one IP protocol each get a match of their own; the others share one.
    const others = apps.filter((app) => !app.protocol && !app.only);
    const matches = [];
    const add = (terms, conditions) => matches.push({
      ...match, conditions: [...match.conditions, ...conditions], services: { terms, conditions: [], negated: false },
    });
    // These are never TCP or UDP, so a rule that also lists ports matches nothing with them.
    const onProtocol = (protocol, type = null) => (listed[0]?.protocol === 'any'
      ? [{ protocol, sourcePorts: null, destinationPorts: null, icmp: type === null ? null : { type, code: null } }] : []);
    for (const { protocol } of apps.filter((app) => app.protocol)) add(onProtocol(protocol.protocol, protocol.type), []);
    for (const app of apps.filter((each) => each.only)) add(onProtocol(app.only), [[app.condition]]);
    if (others.length || !apps.length) {
      const conditions = others.length ? [others.map((app) => app.condition)] : [];
      if (byDefault) {
        const label = others.map((app) => app.name).sort().join(',') || 'any';
        const defined = others.length ? others.map((app) => app.condition.key).sort().join(',') : `any${customApps()}`;
        conditions.push([condition(`panos:application-default:${defined}`, `default ports of application ${label}`, line)]);
      }
      add(listed, conditions);
    }

    const actionText = child(node, 'action')?.text;
    if (actionText !== undefined && actionText !== 'allow' && !DROPS.has(actionText)) problems.push({ why: 'action …' });
    const action = actionText === 'allow' ? 'permit' : 'drop';
    if (at(node, 'qos/marking')?.children.length) firewall.notCompared.push({ what: `QoS marking on rule ${name}`, lines: [line] });
    if (child(node, 'profile-setting')?.children.length) firewall.notCompared.push({ what: `security profiles on rule ${name}`, lines: [line] });

    const type = child(node, 'rule-type')?.text ?? 'universal';
    if (!['universal', 'intrazone', 'interzone'].includes(type)) problems.push({ why: 'rule-type …' });
    const fromZones = members(child(node, 'from'));
    const toZones = members(child(node, 'to'));
    let pairs;
    if (type === 'intrazone' || type === 'interzone') {
      const everyZone = [...zoneNodes.keys()];
      const from = fromZones.includes('any') ? everyZone : fromZones;
      linksOf(from, problems);
      const to = toZones.includes('any') ? everyZone : toZones;
      if (type === 'interzone') linksOf(to, problems);
      pairs = from.map((zone) => [`${name} [${zone}]`, zoneLinks.get(zone) ?? [],
        type === 'intrazone' ? zoneLinks.get(zone) ?? [] : [...new Set(to.filter((other) => other !== zone).flatMap((other) => zoneLinks.get(other) ?? []))]]);
    } else pairs = [[name, linksOf(fromZones, problems), linksOf(toZones, problems)]];

    const zonesUsed = fromZones.includes('any') || toZones.includes('any') ? [...zoneNodes.keys()] : [...fromZones, ...toZones];
    place(node, 'security', 'policy', type === 'intrazone'
      ? (fromZones.includes('any') ? zonesUsed : fromZones).map((zone) => [reach([zone]), reach([zone])])
      : [[reach(fromZones), reach(toZones)]]);
    unreadRest(node, RULE_HARMLESS, problems);
    const unread = unreadList(node, `rule ${name}`, problems);
    // A rule that could not be read may match anything, so it must not be narrowed by its zones.
    if (unread.length) pairs = [[name, 'any', 'any']];
    for (const [wanted, from, to] of pairs) {
      for (const each of unread.length ? matches.slice(0, 1) : matches) rules.push({ name: claim(ruleNames, wanted), lines: [node.line, node.end], in: from, out: to, match: each, action, snat: null, unread });
    }
  }

  // ---- default rules: a local override wins over a pushed one
  const defaultAction = (ruleName, fallback) => {
    const overrides = [vsys, pushedVsys, pushed, pushedShared, shared].flatMap((scope) => ['rulebase', 'post-rulebase']
      .flatMap((book) => entries(at(scope, `${book}/default-security-rules/rules`))))
      .filter((each) => each.entry === ruleName);
    let action = null;
    for (const node of overrides) {
      skip(node, RULE_HARMLESS);
      const value = child(node, 'action')?.text;
      if (value === undefined || action !== null) continue;
      if (value !== 'allow' && !DROPS.has(value)) lost('policy', node, 'default-rule', `${ruleName} action …`);
      action = value === 'allow' ? 'permit' : 'drop';
    }
    return action ?? fallback;
  };
  const intrazone = defaultAction('intrazone-default', 'permit');
  const otherwise = [];
  if (unzoned.length) otherwise.push({ in: unzoned, out: 'any', action: 'drop' }, { in: 'any', out: unzoned, action: 'drop' });
  for (const list of zoneLinks.values()) if (list.length) otherwise.push({ in: list, out: list, action: intrazone });
  otherwise.push({ in: 'any', out: 'any', action: defaultAction('interzone-default', 'drop') });
  firewall.stages = [{ rules, otherwise }];

  // ---- NAT: the first matching rule does both translations, so every rule goes into both lists
  const noTranslation = () => ({ kind: 'none', ranges: [], map: [], keepsPort: true });
  const resolved = (names_, line, problems) => {
    const out = addressList(names_, line, problems);
    if (out.conditions.length || out.ranges.some((range) => range.family !== 4)) problems.push({ why: 'translation needs fixed IPv4 addresses' });
    return out.ranges;
  };
  const oneRange = (ranges) => (ranges.length === 1 ? ranges[0] : null);
  const sizeOf = (range) => range.high - range.low + 1n;

  const holds = (node, name) => Boolean(node) && (node.name === name || node.children.some((each) => holds(each, name)));
  // In an active/active pair a NAT rule bound to one device does nothing on the other.
  // Only an explicit "no" switches the saved section off: the default of an absent element was not found documented.
  const activeActive = at(device, 'deviceconfig/high-availability/enabled')?.text !== 'no'
    && holds(at(device, 'deviceconfig/high-availability'), 'active-active');
  const natNames = new Set();
  for (const { node, name: wanted } of collect('nat')) {
    if (child(node, 'disabled')?.text === 'yes') {
      whole(node);
      continue;
    }
    // NAT depends on where the untranslated packet would go, which is not modelled for a wire. The position and the HA
    // setup are in the key: swapping two rules, or binding them to a device, changes what they do.
    if (wired) {
      natNames.add(wanted);
      const ha = activeActive ? wire(at(device, 'deviceconfig/high-availability')) : '';
      lost('nat', node, `virtual wire nat ${natNames.size}${ha}`, `NAT rule ${node.entry} on a virtual wire`);
      continue;
    }
    const problems = [];
    const { line } = node;
    const name = claim(natNames, wanted);
    unknownFields(node, NAT_FIELDS, problems);
    const binding = child(node, 'active-active-device-binding')?.text;
    if (activeActive && binding !== undefined && binding !== 'both') problems.push({ why: 'active-active-device-binding …' });
    for (const field of ['from', 'to', 'source', 'destination']) if (!child(node, field)) problems.push({ why: `${field} is missing` });
    flag(node, 'disabled', problems);
    memberLists(node, ['from', 'to', 'source', 'destination'], problems);
    const natType = child(node, 'nat-type')?.text ?? 'ipv4';
    if (natType !== 'ipv4') problems.push({ why: 'nat-type …' });

    const match = { ...anyMatch(), families: [4] };
    match.source = addressList(members(child(node, 'source')), line, problems);
    match.destination = addressList(members(child(node, 'destination')), line, problems);
    const serviceName = child(node, 'service')?.text ?? 'any';
    if (serviceName !== 'any') {
      match.services = { terms: [], conditions: [], negated: false };
      service(serviceName, match.services.terms, problems);
    }
    place(node, 'NAT', 'nat', [[reach(members(child(node, 'from'))), reach(members(child(node, 'to')))]]);
    const from = linksOf(members(child(node, 'from')), problems);
    let toLinks = linksOf(members(child(node, 'to')), problems);
    const toInterface = child(node, 'to-interface')?.text ?? 'any';
    if (toInterface !== 'any') {
      if (!linkNames.has(toInterface)) problems.push({ why: `to-interface ${toInterface} is not a known interface`, missing: true });
      toLinks = (toLinks === 'any' ? [...linkNames] : toLinks).filter((link) => link === toInterface);
    }

    let map = [];
    const ports = [];
    const destination = child(node, 'destination-translation');
    if (destination) {
      unknownFields(destination, words('translated-address translated-port dns-rewrite'), problems);
      if (whole(child(destination, 'dns-rewrite'))) firewall.notCompared.push({ what: `DNS rewrite on NAT rule ${name}`, lines: [line] });
      const target = child(destination, 'translated-address');
      const found = target ? oneRange(resolved([target.text], line, problems)) : null;
      const to = found?.family === 4 ? found : null;
      const originals = match.destination.ranges;
      if (!to || match.destination.conditions.length || members(child(node, 'destination')).includes('any')) {
        problems.push({ why: 'destination translation that cannot be expressed' });
      } else {
        for (const { family, low, high } of originals) {
          if (family === 4 && sizeOf(to) === high - low + 1n) map.push({ low, high, toLow: to.low });
          else if (family === 4 && sizeOf(to) === 1n && high - low < 256n) for (let each = low; each <= high; each++) map.push({ low: each, high: each, toLow: to.low });
          else problems.push({ why: 'destination translation that cannot be expressed' });
        }
      }
      const port = child(destination, 'translated-port');
      if (port) {
        const [given, ...more] = portList(port.text);
        const readable = Boolean(given) && given[0] === given[1] && !more.length;
        if (!readable) problems.push({ why: 'translated-port …' });
        const toPort = BigInt(given?.[0] ?? 0);
        const wanted = match.services.terms.flatMap((term) => (term.destinationPorts ? [term.destinationPorts] : [[0, 65535]]));
        if (!readable) ports.length = 0;
        else if (wanted.some(([low, high]) => high - low >= 256)) problems.push({ why: 'translated-port for a wide port range' });
        else {
          const all = new Set(wanted.flatMap(([low, high]) => Array.from({ length: high - low + 1 }, (_, i) => low + i)));
          for (const each of all) ports.push({ low: BigInt(each), high: BigInt(each), toLow: toPort });
        }
      }
    }

    let to = noTranslation();
    let reverse = null;
    const source = child(node, 'source-translation');
    if (source) {
      const [kind] = kids(source);
      if (source.children.length !== 1) problems.push({ why: 'source-translation' });
      else if (kind.name === 'dynamic-ip-and-port' || kind.name === 'dynamic-ip') {
        unknownFields(kind, words('translated-address interface-address fallback'), problems);
        if (whole(child(kind, 'fallback'))) firewall.notCompared.push({ what: `NAT pool fallback on rule ${name}`, lines: [line] });
        const byInterface = child(kind, 'interface-address');
        const listed = child(kind, 'translated-address');
        if (byInterface && !listed && kind.name === 'dynamic-ip-and-port') {
          unknownFields(byInterface, words('interface ip'), problems);
          const via = child(byInterface, 'interface')?.text;
          const link = firewall.links.find((each) => each.name === via);
          const fixed = child(byInterface, 'ip');
          const own = fixed ? parsePrefix(addressText(fixed.text)) : link?.addresses.find((prefix) => prefix.family === 4);
          if (!link) problems.push({ why: `interface ${via} is not a known interface`, missing: true });
          // After destination NAT the packet may leave by another link than the one the interface names.
          else if (!fixed && !destination && toLinks !== 'any' && toLinks.every((each) => each === via)) to = { kind: 'egress-address', ranges: [], map: [], keepsPort: false };
          else if (own?.family === 4 && (fixed || !link.dynamicAddress)) to = { kind: 'pool', ranges: [{ family: 4, low: own.value, high: own.value }], map: [], keepsPort: false };
          else problems.push({ why: 'source translation to an address that cannot be known' });
        } else if (listed && !byInterface) {
          const ranges = resolved(members(listed), line, problems);
          if (ranges.length) to = { kind: 'pool', ranges, map: [], keepsPort: kind.name === 'dynamic-ip' };
        } else problems.push({ why: `source translation ${kind.name}` });
      } else if (kind.name === 'static-ip') {
        unknownFields(kind, words('translated-address bi-directional'), problems);
        const target = child(kind, 'translated-address');
        const after = target ? oneRange(resolved([target.text], line, problems)) : null;
        const before = match.source.conditions.length ? null : oneRange(match.source.ranges);
        if (after?.family !== 4 || !before || before.family !== 4 || sizeOf(before) !== sizeOf(after)) problems.push({ why: 'static translation that cannot be expressed' });
        else {
          to = { kind: 'mapped', ranges: [], map: [{ low: before.low, high: before.high, toLow: after.low }], keepsPort: true };
          if (flag(kind, 'bi-directional', problems)) {
            // The implicit rule: any source zone, towards the translated address.
            reverse = {
              match: { ...anyMatch(), families: [4], destination: { ranges: [after], conditions: [], negated: false }, services: match.services },
              map: [{ low: after.low, high: after.high, toLow: before.low }],
            };
          }
        }
      } else problems.push({ why: `source translation ${kind.name}` });
    }

    unreadRest(node, NAT_HARMLESS, problems);
    const unread = unreadList(node, `nat ${name}`, problems);
    const lines = [node.line, node.end];
    const add = (ruleName, ruleIn, ruleMatch, ruleMap, rulePorts, ruleTo) => {
      firewall.dnat.push({ name: ruleName, lines, in: ruleIn, originalOut: toLinks, match: ruleMatch, family: 4, map: ruleMap, ports: rulePorts, forcesOut: null, unread });
      firewall.snat.push({ name: ruleName, lines, in: ruleIn, out: toLinks, outView: 'original', match: ruleMatch, to: ruleTo, unread });
    };
    // The model cannot say "translates to something unknown", so an unread rule also has to block "same".
    firewall.notUnderstood.push(...unread.map((each) => ({ ...each, scope: 'nat' })));
    add(name, from, match, map, ports, to);
    if (reverse) add(claim(natNames, `${name} (reverse)`), 'any', reverse.match, reverse.map, [], noTranslation());
  }

  // ---- other rulebases
  const reachLinks = (names_) => ({
    inside: names_.some((each) => linkNames.has(each)),
    away: otherRouters.filter((each) => members(child(each, 'interface')).some((each_) => names_.includes(each_))).map((each) => `virtual router ${each.entry}`),
  });
  const interfaceElsewhere = (name) => !linkNames.has(name) && otherRouters.some((each) => members(child(each, 'interface')).includes(name));
  const zoneElsewhere = (zone) => !zoneLinks.get(zone)?.length && Boolean(zoneAway.get(zone)?.length);
  const allElsewhere = (names_, elsewhereTest) => names_.length > 0 && names_.every(elsewhereTest);
  const reportUndefined = (entry, kind, missing) => {
    for (const what of missing) {
      const found = unreadEntry(entry.line, `${kind} rule ${entry.entry}: ${what} is not defined`, `${kind} names`, entry, false);
      firewall.notUnderstood.push({ ...found, scope: 'policy' });
    }
  };
  const linkSettings = (node) => (node?.children ?? []).flatMap((each) => (each.name === 'sdwan-link-settings' ? [each] : linkSettings(each)));
  const steering = [];
  for (const scope of [vsys, pushedVsys, pushed, shared, pushedShared].filter(Boolean)) {
    for (const book of RULEBASES) {
      for (const each of kids(child(scope, book))) {
        const active = entries(child(each, 'rules')).filter((entry) => child(entry, 'disabled')?.text !== 'yes');
        const read = ['security', 'nat', 'default-security-rules'].includes(each.name);
        // A local (not pre or post) rulebase outside a vsys has no known place in the order, so it is not read.
        const unplaced = book === 'rulebase' && scope !== vsys && scope !== pushedVsys && (each.name === 'security' || each.name === 'nat');
        for (const entry of active) if (child(entry, 'schedule')) usedSchedules.add(child(entry, 'schedule').text);
        // Disabled rules, and unplaced ones without an active one, have no effect.
        if (read) for (const entry of entries(child(each, 'rules'))) if (child(entry, 'disabled')?.text === 'yes') whole(entry);
        if (unplaced && active.length) lost('policy', each, book, `shared ${each.name} rules`);
        else if (read) child(each, 'rules');
        else if ((!each.children.length && OTHER_RULEBASES.has(each.name)) || (!active.length && child(each, 'rules'))) {
          for (const entry of entries(child(each, 'rules'))) whole(entry);
        }
        else if (each.name === 'sdwan') {
          whole(each);
          for (const entry of active) {
            const from = members(child(entry, 'from'));
            const to = members(child(entry, 'to'));
            place(entry, 'SD-WAN', 'policy', [[reach(from), reach(to)]]);
            reportUndefined(entry, 'SD-WAN', [...from, ...to].filter((zone) => zone !== 'any' && !zoneNodes.has(zone)).map((zone) => `zone ${zone}`));
            if (!allElsewhere(from, zoneElsewhere)) steering.push(entry);
          }
        } else if (each.name === 'pbf') {
          whole(each);
          for (const entry of active) {
            const zones = members(at(entry, 'from/zone'));
            const interfaces = members(at(entry, 'from/interface'));
            const from = interfaces.length ? reachLinks(interfaces) : reach(zones.length ? zones : ['any']);
            const egress = at(entry, 'action/forward/egress-interface')?.text;
            let to = egress ? reachLinks([egress]) : { inside: from.inside, away: [] };
            if (at(entry, 'action/forward-to-vsys')) to = { inside: false, away: [`vsys ${at(entry, 'action/forward-to-vsys').text}`] };
            for (const name of to.away) if (!awayLines.has(name)) awayLines.set(name, []);
            place(entry, 'PBF', 'policy', [[from, to]]);
            reportUndefined(entry, 'PBF', [
              ...zones.filter((zone) => zone !== 'any' && !zoneNodes.has(zone)).map((zone) => `zone ${zone}`),
              ...[...interfaces, ...(egress ? [egress] : [])].filter((name) => !linkNames.has(name) && !interfaceElsewhere(name)).map((name) => `interface ${name}`),
            ]);
            // Left out only when everything it takes traffic from is known to be in another router.
            const elsewhereOnly = interfaces.length ? allElsewhere(interfaces, interfaceElsewhere) : allElsewhere(zones, zoneElsewhere);
            if (!elsewhereOnly) steering.push(entry);
          }
        }
        else if (whole(each).name === 'dos') firewall.notCompared.push(...active.map((entry) => ({ what: `DoS rule ${entry.entry}`, lines: [entry.line, entry.end] })));
        else if (['qos', 'decryption'].includes(each.name)) firewall.notCompared.push({ what: `${each.name} rules`, lines: [each.line] });
        else lost('policy', each, book, `${each.name} rules`);
      }
    }
  }
  // SD-WAN path choice also depends on what each link and its profile say.
  const steeringLinks = () => [child(network, 'sdwan-interface-profile'), ...linkSettings(child(network, 'interface'))].filter(Boolean).map(wire).join('');
  if (wired) {
    // A wire looks up no route, so steering would have no effect in the model: each rule has to block instead.
    steering.forEach((each, i) => lost('policy', each, `virtual wire steering ${i + 1}${steeringLinks()}`, `PBF or SD-WAN rule ${each.entry} on a virtual wire`));
  } else if (steering.length) {
    firewall.steersTraffic = {
      yes: true, why: 'policy-based forwarding or SD-WAN rules',
      key: steering.map(deep).join('') + steeringLinks(),
      lines: steering.map((each) => each.line),
    };
  }

  if (usedSchedules.size) {
    const zone = at(device, 'deviceconfig/system/timezone');
    const used = [...usedSchedules].map((name) => objects.get('schedule').get(name)).filter(Boolean);
    firewall.notCompared.push({ what: 'the clock and time zone, which decide when schedules apply', lines: (zone ? [zone] : used).map((each) => each.line) });
  }

  // ---- traffic between routers: the routes that carry it, and the default rules that judge it
  for (const each of routers) {
    for (const route of ['ip', 'ipv6'].flatMap((table) => entries(at(each, `routing-table/${table}/static-route`)))) {
      const target = at(route, 'nexthop/next-vr')?.text;
      if (target === undefined || notForUnicast(route) || (each !== router && target !== router?.entry)) continue;
      const found = unreadEntry(route.line, `static route ${route.entry} of ${each.entry} to virtual router ${target}`, 'next-vr', route);
      const other = routers.find((one) => one.entry === (each === router ? target : each.entry));
      firewall.notUnderstood.push({ ...found, key: found.key + (other ? deep(other) : ''), scope: 'routes' });
    }
  }
  if (otherRouters.length) {
    for (const each of vsysRouters) {
      for (const profile of ['redist-profile', 'redist-profile-ipv6'].flatMap((kind) => entries(at(each, `protocol/${kind}`)))) {
        lost('routes', profile, `redistribution ${each.entry}`, `redistribution profile ${profile.entry} of virtual router ${each.entry}`);
      }
    }
  }
  if (awayLines.size && firewall.links.some((link) => link.zone !== null)) {
    const defaults = `intrazone ${intrazone}, interzone ${otherwise.at(-1).action}`;
    firewall.notUnderstood.push({
      line: vsys.line, scope: 'policy', shared: true, key: `panos:defaults between routers:${defaults}`,
      text: `default rules for traffic to or from another virtual router or vsys: ${defaults}`,
    });
  }
  for (const [name, lines] of awayLines) firewall.notCompared.push({ what: `${name}, compare it on its own`, lines });

  // ---- whatever nothing above looked at
  const scopeOf = (path) => {
    if (path.includes('/virtual-router')) return 'routes';
    if (path.includes('/interface') || path.includes('/zone')) return 'links';
    return path.includes('/nat') ? 'nat' : 'policy';
  };
  const sweep = (node, path) => {
    for (const each of node.children) {
      if (each.whole || each.name === 'description' || each.name === 'comment') continue;
      const where = `${path}/${each.name}`;
      if (each.seen) sweep(each, where);
      else lost(scopeOf(where), each, path);
    }
  };
  sweep(config, 'config');

  // ---- Panorama
  const server = (node) => node && (node.name.startsWith('panorama-server') || node.children.some(server));
  const hasPushed = [shared, pushedShared, pushed, pushedVsys, vsys].some((scope) => ['pre-rulebase', 'post-rulebase']
    .some((book) => entries(at(scope, `${book}/security/rules`)).length));
  if (server(at(device, 'deviceconfig/system')) && !hasPushed) {
    firewall.notUnderstood.push({
      line: at(device, 'deviceconfig/system').line, scope: 'policy', shared: false, key: 'panos:panorama-not-merged',
      text: 'This firewall is managed by Panorama but holds no pushed rules. Export the merged config ("show config merged").',
    });
  }
  return firewall;
}
