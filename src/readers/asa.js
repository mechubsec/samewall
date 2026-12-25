// Cisco ASA 8.3 and later, "show running-config". What is assumed or left open is in docs/limits/asa.md.

import { ANY4, ANY6, ReaderError, anyAddress, anyMatch, anyService, checkModel, newFirewall } from '../model.js';
import { formatIp, parseIp, parsePrefix, rangeOf } from '../ip.js';

const table = (text) => new Map(text.trim().split(/\s+/).map((pair) => {
  const [name, number] = pair.split(':');
  return [name, Number(number)];
}));

const PORTS = table(`aol:5190 bgp:179 biff:512 bootpc:68 bootps:67 chargen:19 cifs:3020 citrix-ica:1494 cmd:514 ctiqbe:2748
  daytime:13 discard:9 dnsix:195 domain:53 echo:7 exec:512 finger:79 ftp:21 ftp-data:20 gopher:70 h323:1720 hostname:101
  http:80 https:443 ident:113 imap4:143 irc:194 isakmp:500 kerberos:750 klogin:543 kshell:544 ldap:389 ldaps:636 login:513
  lotusnotes:1352 lpd:515 mobile-ip:434 nameserver:42 netbios-dgm:138 netbios-ns:137 netbios-ssn:139 nfs:2049 nntp:119
  ntp:123 pcanywhere-data:5631 pcanywhere-status:5632 pim-auto-rp:496 pop2:109 pop3:110 pptp:1723 radius:1645
  radius-acct:1646 rip:520 rsh:514 rtsp:554 secureid-udp:5510 sip:5060 smtp:25 snmp:161 snmptrap:162 sqlnet:1521 ssh:22
  sunrpc:111 syslog:514 tacacs:49 talk:517 telnet:23 tftp:69 time:37 uucp:540 vxlan:4789 who:513 whois:43 www:80 xdmcp:177`);
const PROTOCOLS = table(`ah:51 eigrp:88 esp:50 gre:47 icmp:1 icmp6:58 igmp:2 igrp:9 ipinip:4 nos:94 ospf:89 pcp:108 pim:103
  sctp:132 snp:109 tcp:6 udp:17`);
const ICMP4 = table(`echo-reply:0 unreachable:3 source-quench:4 redirect:5 alternate-address:6 echo:8 router-advertisement:9
  router-solicitation:10 time-exceeded:11 parameter-problem:12 timestamp-request:13 timestamp-reply:14
  information-request:15 information-reply:16 mask-request:17 mask-reply:18 traceroute:30 conversion-error:31
  mobile-redirect:32`);
const ICMP6 = table(`unreachable:1 packet-too-big:2 time-exceeded:3 parameter-problem:4 echo:128 echo-reply:129
  membership-query:130 membership-report:131 membership-reduction:132 router-solicitation:133 router-advertisement:134
  neighbor-solicitation:135 neighbor-advertisement:136 neighbor-redirect:137 router-renumbering:138`);

// Top-level commands with no effect on which new through-traffic is forwarded, or how.
const NO_EFFECT = new RegExp(`^(no )?(${[
  'hostname', 'domain-name', 'enable', 'passwd', 'password', 'names', 'name', 'boot', 'ftp', 'clock', 'time-range',
  'dns', 'pager', 'logging', 'mtu', 'failover', 'monitor-interface', 'icmp', 'asdm', 'timeout', 'dynamic-access-policy-record',
  'user-identity', 'aaa-server', 'aaa authentication (ssh|telnet|http|serial|enable|login-history|secure-http-client)', 'object-group-search', 'asp', 'aaa authorization (command|exec)',
  'aaa accounting', 'aaa local', 'aaa proxy-limit', 'http', 'snmp', 'snmp-server', 'service', 'telnet', 'ssh', 'console', 'management-access',
  'threat-detection', 'ntp', 'ssl', 'group-policy', 'username', 'tunnel-group', 'class-map', 'policy-map', 'prompt',
  'call-home', 'fragment', 'regex', 'crashinfo', 'terminal', 'privilege', 'banner', 'dhcpd', 'dhcprelay', 'dhcp-client',
  'lacp', 'license', 'compression', 'quota', 'prefix-list', 'ipv6 prefix-list', 'as-path', 'community-list', 'route-map',
  'sla', 'track', 'key', 'trustpool', 'tls-proxy', 'auth-prompt', 'jumbo-frame', 'config-register', 'mac-address',
  'mac-address-table', 'capture', 'xlate', 'ip local', 'ip audit', 'access-list', 'webvpn', 'crypto', 'smtp-server',
  'firewall', 'vpn', 'vpn-addr-assign', 'ipv6-vpn-addr-assign', 'ldap', 'attribute', 'ikev1', 'ikev2', 'cts',
].join('|')})( |$)`);
const INTERFACE_NO_EFFECT = /^(no )?(description|speed|duplex|vlan|mtu|channel-group|standby|media-type|flowcontrol|delay|negotiation|mac-address|tunnel|ospf|ipv6 (nd|enable|ospf|dhcp)|dhcprelay|dhcp client|pppoe client|authentication|hello-interval|hold-time|split-horizon|summary-address|rip|isis|lacp)( |$)/;

/** Text to numbered lines grouped under their top-level command. */
function toBlocks(text) {
  const blocks = [];
  String(text ?? '').replace(/^\uFEFF/, '').split(/\r\n?|\n/).forEach((raw, index) => {
    const line = raw.replace(/<-+ More -+>/g, '').replace(/\s+$/, '');
    if (!line.trim()) return;
    if (/^\s*!/.test(line)) return;
    // A pasted CLI prompt, with or without the command typed after it.
    if (/^[\w./-]+(\/[\w-]+)?(\(config[^)]*\))?[#>]( .*)?$/.test(line)) return;
    const entry = { line: index + 1, text: line.trim().replace(/\s+/g, ' ') };
    if (/^\s/.test(line) && blocks.length) blocks.at(-1).children.push(entry);
    else blocks.push({ ...entry, children: [] });
  });
  return blocks;
}

/** A netmask as a prefix length, or null. */
function maskLength(text) {
  const mask = parseIp(text);
  if (!mask || mask.family !== 4) return null;
  const bits = mask.value.toString(2).padStart(32, '0');
  return /^1*0*$/.test(bits) ? bits.indexOf('0') === -1 ? 32 : bits.indexOf('0') : null;
}

const isIdentity = (real, mapped) => real.length === mapped.length
  && real.every((range, i) => range.family === mapped[i].family && range.low === mapped[i].low && range.high === mapped[i].high);
const sizeOf = (range) => range.high - range.low;
const condition = (key, label, line, extra = {}) => ({ key, label, shared: true, assumption: false, lines: [line], ...extra });
const addresses = (ranges, conditions = []) => ({ ranges, conditions, negated: false });
const services = (terms) => ({ terms, conditions: [], negated: false });
const term = (protocol, extra = {}) => ({ protocol, sourcePorts: null, destinationPorts: null, icmp: null, ...extra });

// Nothing from a config is shown but where a statement stands and its keyword: the rest can be a password or a key,
// and the report may be posted. A first word is shown only if it is an ASA command word listed here (a value wrapped
// onto its own line is not one), a second word only if it is in the second list.
const COMMAND_WORDS = new Set(('aaa aaa-server access-group access-list arp asdm asp attribute authentication auto-update banner boot '
  + 'bridge-group call-home capture class class-map clock cluster compression config-register console crashinfo crypto cts '
  + 'delay description dhcp dhcp-client dhcpd dhcprelay dns domain-name dynamic-access-policy-record eigrp enable established event '
  + 'failover filter firewall fixup flow-export forward fqdn fragment ftp group-object group-policy hello hostname hpm http '
  + 'icmp icmp-object igmp ikev1 ikev2 inspect interface ip ipsec ipv6 ipv6-vpn-addr-assign isakmp isis jumbo-frame key lacp ldap '
  + 'license logging mac-address mac-address-table management-access match member-interface mode monitor-interface mroute mtu '
  + 'multicast-routing name nameif names nat neighbor network network-object ntp object object-group object-group-search ospf pager '
  + 'passwd password pim policy-map policy-route port port-object pppoe prefix-list privilege prompt protocol-object quota '
  + 'radius-server range regex route route-map router same-security-traffic security-group security-level service service-object '
  + 'service-policy set shutdown sla smtp-server snmp snmp-server ssh ssl standby subnet host sysopt tacacs-server tcp-map telnet '
  + 'terminal threat-detection time-range timeout tls-proxy track trustpool tunnel tunnel-group url-block url-cache url-server '
  + 'username virtual vlan vpdn vpn vpn-addr-assign vpn-filter vrf vrrp wccp webvpn xlate zone zone-member '
  + 'extended standard ethertype webtype').split(' '));
const SECOND_WORDS = new Set(['address', 'authentication', 'client', 'connection', 'enable', 'extended', 'route']);
const shown = (statement, place) => {
  const words = statement.split(' ');
  const head = words.splice(0, words[0] === 'no' ? 2 : 1);
  const known = COMMAND_WORDS.has(head.at(-1));
  return `${place ? `${place}: ` : ''}${known ? `${head.join(' ')}${SECOND_WORDS.has(words[0]) ? ` ${words[0]}` : ''} …` : 'a statement that is not known'}`;
};

/** Something a statement names or says that the reader cannot use. */
class Unusable extends Error {}

const LOG_LEVEL = /^([0-7]|emergencies|alerts|critical|errors|warnings|notifications|informational|debugging)$/;
const WEEK = ['friday', 'monday', 'saturday', 'sunday', 'thursday', 'tuesday', 'wednesday'];
const DAY_WORDS = new Map([['daily', WEEK], ['weekdays', ['monday', 'tuesday', 'wednesday', 'thursday', 'friday']], ['weekend', ['saturday', 'sunday']], ...WEEK.map((day) => [day, [day]])]);
const MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
const two = (value) => String(value).padStart(2, '0');
const clock = (text) => {
  const match = /^(\d{1,2}):(\d{2})$/.exec(text ?? '');
  return match && Number(match[1]) < 24 && Number(match[2]) < 60 ? `${two(match[1])}:${match[2]}` : null;
};

/** A time-range in the form shared with the other readers, '' when it covers the whole week, or null when it has no such form. */
function scheduleOf(statements) {
  const absolute = /^absolute start (\S+) (\d+) (\S+) (\d{4}) end (\S+) (\d+) (\S+) (\d{4})$/i.exec(statements[0] ?? '');
  if (absolute) {
    const at = (time, day, month, year) => {
      const index = MONTHS.indexOf(month.toLowerCase());
      return clock(time) && index >= 0 ? `${year}/${two(index + 1)}/${two(day)}@${clock(time)}` : null;
    };
    const from = at(...absolute.slice(1, 5));
    const to = at(...absolute.slice(5, 9));
    return statements.length === 1 && from && to ? `once=${from}-${to}` : null;
  }
  const days = new Map();
  for (const statement of statements) {
    const match = /^periodic ((?:[a-z]+ )+)(\S+) to (\S+)$/i.exec(statement);
    const chosen = match?.[1].trim().toLowerCase().split(' ').flatMap((word) => DAY_WORDS.get(word) ?? [null]);
    const [from, to] = [clock(match?.[2]), clock(match?.[3])];
    if (!match || chosen.includes(null) || !from || !to || from >= to) return null;
    for (const day of chosen) days.set(day, new Set([...(days.get(day) ?? []), `${from}-${to}`]));
  }
  if (!days.size) return null;
  const times = [...days].sort().map(([day, spans]) => [day, [...spans].sort().join(',')]);
  if (times.length < 7 || times.some(([, spans]) => spans !== times[0][1])) return `weekly ${times.map(([day, spans]) => `${day}=${spans}`).join(';')}`;
  return times[0][1] === '00:00-23:59' ? '' : `daily=${times[0][1]}`;
}

/**
 * Read an ASA running config into a Firewall.
 * @param {string} text
 * @param {{context?: string}} [options] context: the VRF to read when the config has several
 * @returns {import('../model.js').Firewall}
 */
export function readAsa(text, { context } = {}) {
  const blocks = toBlocks(text);
  const firewall = newFirewall('asa');
  if (blocks.some((block) => /^context \S+$/.test(block.text))) {
    const contexts = blocks.filter((block) => /^context \S+$/.test(block.text)).map((block) => block.text.split(' ')[1]);
    throw new ReaderError(`This is the system configuration of a firewall in multiple-context mode. Paste the running config of one context (${contexts.join(', ')}).`, contexts);
  }
  if (!blocks.some((block) => block.text.startsWith('interface ') && block.children.some((child) => child.text.startsWith('nameif ')))) {
    throw new ReaderError('This does not look like a Cisco ASA config: no interface with a nameif.');
  }
  if (!blocks.some((block) => block.text === ': end' || block.text.startsWith('Cryptochecksum:'))) {
    throw new ReaderError('This ASA config is cut off: it has no ": end" line at the bottom. Paste the whole "show running-config".');
  }
  const version = blocks.map((block) => /^(?:ASA|PIX) Version (\d+)\.(\d+)/.exec(block.text)).find(Boolean);
  if ((version && (Number(version[1]) < 8 || (Number(version[1]) === 8 && Number(version[2]) < 3)))
    || blocks.some((block) => /^(global \(|static \(|nat \([^,)]*\) \d)/.test(block.text))) {
    throw new ReaderError('This ASA config is older than 8.3. Its NAT and access lists work differently and are not supported.');
  }
  if (blocks.some((block) => block.text === 'firewall transparent')) throw new ReaderError('Transparent mode is not supported.');

  // ---- Definitions ----
  const names = new Map();
  const objects = new Map(); // object network, object service
  const groups = new Map(); // object-group
  const timeRanges = new Map();
  const acls = new Map();
  const interfaces = new Map(); // nameif -> link plus reader-only fields
  const definitions = new Map(); // name -> definition text, for unread keys
  const define = (name, block) => definitions.set(name, [...(definitions.get(name) ?? []), block.text, ...block.children.map((child) => child.text)]);
  const zoneTexts = blocks.filter((block) => /^clock (timezone|summer-time) /.test(block.text)).map((block) => block.text);

  for (const block of blocks) {
    const words = block.text.split(' ');
    if (words[0] === 'name' && words.length >= 3) {
      names.set(words[2], words[1]);
      define(words[2], block);
    } else if (words[0] === 'object' && (words[1] === 'network' || words[1] === 'service')) {
      const object = objects.get(words[2]) ?? { kind: words[1], name: words[2], body: [], nat: [] };
      for (const child of block.children) {
        if (child.text.startsWith('description ')) continue;
        (child.text.startsWith('nat ') ? object.nat : object.body).push(child);
      }
      objects.set(words[2], object);
      const own = block.children.filter((child) => !/^(nat|description) /.test(child.text));
      define(words[2], { text: `object ${words[1]}`, children: own });
    } else if (words[0] === 'object-group') {
      groups.set(words[2], { type: words[1], portProtocol: words[3] ?? null, members: block.children.filter((child) => !child.text.startsWith('description ')) });
      define(words[2], block);
    } else if (words[0] === 'time-range') {
      timeRanges.set(words[1], block);
      define(words[1], block);
    } else if (words[0] === 'access-list') {
      const list = acls.get(words[1]) ?? [];
      list.push(block);
      acls.set(words[1], list);
      define(words[1], block);
    } else {
      const named = /^(?:route-map|group-policy|tunnel-group|(?:ipv6 )?prefix-list|ip local pool|community-list(?: standard| expanded)?|as-path access-list|class-map(?: type \S+)?|policy-map(?: type \S+ \S+)?|crypto ipsec (?:profile|ikev2 ipsec-proposal|ikev1 transform-set)) (\S+)/.exec(block.text);
      if (named) define(named[1], block);
    }
  }
  const tracking = blocks.filter((block) => /^(track|sla) /.test(block.text)).flatMap((block) => [block.text, ...block.children.map((child) => child.text)]);

  /** The lines of a statement and the definitions of everything they name, all the way down, as a JSON list. Every shared key uses it. */
  const closure = (lines) => {
    const seen = new Set();
    const parts = [lines].flat();
    if (parts.some((part) => part.includes(' track '))) parts.push(...tracking);
    for (let i = 0; i < parts.length; i++) {
      // "(inside,outside)" names two interfaces.
      for (const word of parts[i].split(' ').flatMap((each) => [each, ...(/^\(([^,()]+),([^,()]+)\)$/.exec(each)?.slice(1) ?? [])])) {
        if (seen.has(word) || !definitions.has(word)) continue;
        seen.add(word);
        parts.push(...definitions.get(word));
      }
    }
    return JSON.stringify(parts);
  };
  // text is shown; the key, which never is, holds the whole of what is in `lines`.
  const unreadEntry = (line, text, lines) => ({ line, text, key: `asa:${closure(lines)}`, shared: true });
  const notUnderstood = (line, text, scope, lines) => firewall.notUnderstood.push({ ...unreadEntry(line, text, lines), scope });
  const resolve = (word) => names.get(word) ?? word;
  const blockLines = (block) => [block.text, ...block.children.map((child) => child.text)];

  // ---- Interfaces ----
  const vrfOf = (block) => block.children.map((child) => /^vrf (\S+)$/.exec(child.text)?.[1]).find(Boolean) ?? null;
  const vrfs = [...new Set(blocks.filter((block) => block.text.startsWith('interface ')).map(vrfOf).filter(Boolean))];
  if (vrfs.length && !['global', ...vrfs].includes(context)) {
    throw new ReaderError(`This config has several routing tables. Choose one: ${['global', ...vrfs].join(', ')}.`, ['global', ...vrfs]);
  }
  const vrf = vrfs.length && context !== 'global' ? context : null;
  const steering = [];
  const nameifs = new Set(blocks.flatMap((block) => block.children.map((child) => /^nameif (\S+)$/.exec(child.text)?.[1])).filter(Boolean));

  // ---- what each link hangs on ----
  const hardware = new Map(blocks.filter((each) => each.text.startsWith('interface ')).map((each) => [each.text.slice('interface '.length), each]));
  const has = (block, pattern) => block.children.some((child) => pattern.test(child.text));
  const inList = (list, id) => list.split(',').some((part) => { const [low, high = low] = part.split('-').map(Number); return low <= id && id <= high; });
  const carriesVlan = (block, id) => has(block, new RegExp(`^switchport (access|trunk native) vlan ${id}$`))
    || block.children.some((child) => inList(/^switchport trunk allowed vlan (?:add )?([\d,-]+)$/.exec(child.text)?.[1] ?? '0', id));
  /** The devices under an interface: its parent port, the members of a bundle, bridge group or VLAN, and theirs. */
  const devicesUnder = (device, seen = new Set()) => {
    const block = hardware.get(device);
    if (!block || seen.has(device)) return seen;
    seen.add(device);
    const members = (test) => [...hardware].filter(([, each]) => test(each)).map(([name]) => name);
    let hit;
    const under = block.children.flatMap((child) => /^member-interface (\S+)$/.exec(child.text)?.[1] ?? []);
    if (device.includes('.')) under.push(device.split('.')[0]);
    if ((hit = /^port-channel(\d+)$/i.exec(device))) under.push(...members((each) => has(each, new RegExp(`^channel-group ${hit[1]}( |$)`))));
    if ((hit = /^bvi(\d+)$/i.exec(device))) under.push(...members((each) => has(each, new RegExp(`^bridge-group ${hit[1]}$`))));
    if ((hit = /^vlan ?(\d+)$/i.exec(device))) under.push(...members((each) => carriesVlan(each, Number(hit[1]))));
    // A port in a bridge group hangs together with the others in it.
    for (const child of block.children) {
      if ((hit = /^bridge-group (\d+)$/.exec(child.text))) under.push(...members((each) => has(each, new RegExp(`^bridge-group ${hit[1]}$`))));
    }
    for (const each of under) devicesUnder(each, seen);
    return seen;
  };
  /** Down for certain: shut itself, on a shut parent, or a bundle whose members are all down. */
  const isDown = (device) => {
    const block = hardware.get(device);
    if (!block) return false;
    if (has(block, /^shutdown$/) || (device.includes('.') && isDown(device.split('.')[0]))) return true;
    const channel = /^port-channel(\d+)$/i.exec(device)?.[1];
    const members = channel
      ? [...hardware].filter(([, each]) => has(each, new RegExp(`^channel-group ${channel}( |$)`))).map(([name]) => name)
      : block.children.flatMap((child) => /^member-interface (\S+)$/.exec(child.text)?.[1] ?? []);
    return members.length > 0 && members.every(isDown);
  };
  const attachmentOf = (device) => {
    const devices = [...devicesUnder(device)].sort();
    const wiring = /^(no )?(vlan|channel-group|member-interface|bridge-group|switchport|media-type|tunnel|forward)\b/;
    // The link's own state is in "enabled"; that of a port under it decides whether the link has a wire.
    const parts = devices.map((each) => [each, hardware.get(each).children.map((child) => child.text)
      .filter((text) => wiring.test(text) || (each !== device && text === 'shutdown')).sort()]);
    const vlan = hardware.get(device).children.map((child) => /^vlan (\d+)$/.exec(child.text)?.[1]).find(Boolean);
    const lines = devices.flatMap((each) => [hardware.get(each).line, ...hardware.get(each).children.filter((child) => wiring.test(child.text)).map((child) => child.line)]);
    return { key: `asa:${JSON.stringify(parts)}`, vlan: vlan === undefined ? null : Number(vlan), lines };
  };

  for (const block of blocks.filter((each) => each.text.startsWith('interface '))) {
    const device = block.text.slice('interface '.length);
    const nameif = block.children.map((child) => /^nameif (\S+)$/.exec(child.text)?.[1]).find(Boolean);
    if (!nameif || (vrfs.length && vrfOf(block) !== vrf)) continue;
    if (interfaces.has(nameif)) {
      notUnderstood(block.line, `interface ${nameif}: a second interface with this nameif`, 'links', blockLines(block));
      continue;
    }
    const link = {
      name: nameif, zone: nameif, kind: /^tunnel/i.test(device) ? 'tunnel' : 'port', addresses: [], dynamicAddress: false, enabled: true,
      lines: [block.line, ...block.children.map((child) => child.line)],
    };
    const info = { link, level: nameif.toLowerCase() === 'inside' ? 100 : 0, managementOnly: false, protectedTunnel: false };
    for (const { line, text: statement } of block.children) {
      let match;
      if (statement.startsWith('nameif ')) continue;
      if ((match = /^security-level (\d+)$/.exec(statement))) info.level = Number(match[1]);
      else if (/^(no )?shutdown$/.test(statement)) continue; // see isDown
      else if (statement === 'management-only') info.managementOnly = true;
      else if (statement === 'no management-only') continue;
      else if (/^ip address (dhcp|pppoe)( |$)/.test(statement)) {
        link.dynamicAddress = true;
        if (/ setroute/.test(statement)) firewall.learnsRoutes = { yes: true, why: `default route learned on ${nameif}`, byLease: true };
      } else if ((match = /^ip address (\S+) (\S+)( standby \S+)?$/.exec(statement))) {
        const ip = parseIp(resolve(match[1]));
        const length = maskLength(match[2]);
        if (ip?.family === 4 && length !== null) link.addresses.push({ ...ip, length });
        else notUnderstood(line, shown(statement, `interface ${nameif}`), 'links', statement);
      } else if (/^no ip address$/.test(statement)) continue;
      else if (/^ipv6 address (autoconfig|dhcp)/.test(statement)) {
        link.dynamicAddress = true;
        if (/ default/.test(statement)) firewall.learnsRoutes = { yes: true, why: `default route learned on ${nameif}`, byLease: true };
      } else if (/^ipv6 address \S+ link-local/.test(statement)) continue;
      else if ((match = /^ipv6 address (\S+)( standby \S+)?$/.exec(statement))) {
        const prefix = parsePrefix(match[1]);
        if (prefix?.family === 6) link.addresses.push(prefix);
        else notUnderstood(line, shown(statement, `interface ${nameif}`), 'links', statement);
      } else if (/^policy-route /.test(statement)) steering.push({ line, text: `${nameif} ${statement}` });
      else if (/^tunnel protection /.test(statement)) info.protectedTunnel = true;
      else if (/^member-interface /.test(statement)) continue; // part of the attachment
      else if (/^(dhcp|pppoe) client route /.test(statement)) notUnderstood(line, shown(statement, `interface ${nameif}`), 'routes', `interface ${nameif}: ${statement}`);
      else if (/^bridge-group /.test(statement)) notUnderstood(line, shown(statement, `interface ${nameif}`), 'links', [`interface ${nameif}: ${statement}`, attachmentOf(device).key]);
      else if (!INTERFACE_NO_EFFECT.test(statement) || /^vrf /.test(statement)) {
        notUnderstood(line, shown(statement, `interface ${nameif}`), 'links', `interface ${nameif}: ${statement}`);
      }
    }
    // IPv6 is off until an address or "ipv6 enable" turns it on. Cisco does not say what then happens to IPv6 that arrives.
    if (!block.children.some((child) => /^ipv6 (enable$|address )/.test(child.text))) link.carries = { 6: null };
    link.attachment = attachmentOf(device);
    link.enabled = !isDown(device);
    interfaces.set(nameif, info);
    firewall.links.push(link);
    definitions.set(nameif, [`interface ${device}`, ...block.children.map((child) => child.text)]);
  }
  const linkOf = (name) => {
    if (!interfaces.has(name)) throw new Unusable(`unknown interface ${name}`);
    return interfaces.get(name);
  };
  const interfaceAddress = (name, family) => {
    const found = linkOf(name).link.addresses.find((each) => each.family === family);
    return found ? { family, low: found.value, high: found.value } : null;
  };

  // ---- Objects ----
  const strayLines = new Map(); // unknown line of an object that NAT uses -> object name
  const addressOf = (word, mask) => {
    const address = resolve(word);
    if (mask !== undefined) {
      const ip = parseIp(address);
      const length = maskLength(mask);
      if (!ip || ip.family !== 4 || length === null) throw new Unusable(`bad address ${word} ${mask}`);
      return rangeOf({ ...ip, length });
    }
    const prefix = parsePrefix(address);
    if (!prefix) throw new Unusable(`bad address ${word}`);
    return rangeOf(prefix);
  };

  // Without a lookup interface an ASA resolves no name, whatever other DNS settings it has.
  const lookupOff = !blocks.some((block) => block.text.startsWith('dns domain-lookup '));
  const fqdn = (version4or6, host, line) => condition(`fqdn:${host.toLowerCase()}${lookupOff ? ':asa:no-lookup' : ''}`, `FQDN ${host}`, line, { assumption: true, real: true, version: version4or6 });

  /** The one line that defines an object. For NAT, lines the reader does not know are reported and passed over. */
  const bodyOf = (name, object, kind, lenient, record = true) => {
    const known = lenient ? object.body.filter((each) => kind.test(each.text)) : object.body;
    if (known.length !== 1) throw new Unusable(`object ${name} has ${known.length} defining lines`);
    for (const each of object.body) if (record && each !== known[0]) strayLines.set(each, name);
    return known[0];
  };

  const objectAddresses = (name, lenient = false, record = true) => {
    const object = objects.get(name);
    if (!object || object.kind !== 'network') throw new Unusable(`undefined network object ${name}`);
    const { line, text: statement } = bodyOf(name, object, /^(host|subnet|range|fqdn) /, lenient, record);
    const words = statement.split(' ');
    if (words[0] === 'host' && words.length === 2) return { ranges: [addressOf(words[1])], conditions: [] };
    if (words[0] === 'subnet' && words.length <= 3) return { ranges: [addressOf(words[1], words[2])], conditions: [] };
    if (words[0] === 'range' && words.length === 3) {
      const low = addressOf(words[1]);
      const high = addressOf(words[2]);
      if (low.family !== high.family || low.low > high.low) throw new Unusable(`bad range in ${name}`);
      return { ranges: [{ family: low.family, low: low.low, high: high.low }], conditions: [] };
    }
    if (words[0] === 'fqdn' && words.length === 2) return { ranges: [], conditions: [fqdn(null, words[1], line)] };
    if (words[0] === 'fqdn' && words.length === 3 && /^v[46]$/.test(words[1])) return { ranges: [], conditions: [fqdn(Number(words[1][1]), words[2], line)] };
    throw new Unusable(`network object ${name}: ${statement}`);
  };

  const groupOf = (name, type, seen) => {
    const group = groups.get(name);
    if (!group || (type && group.type !== type)) throw new Unusable(`undefined ${type ?? ''} object-group ${name}`);
    if (seen.has(name)) throw new Unusable(`object-group ${name} contains itself`);
    return { group, seen: new Set([...seen, name]) };
  };

  const groupAddresses = (name, seen = new Set()) => {
    const { group, seen: next } = groupOf(name, 'network', seen);
    const result = { ranges: [], conditions: [] };
    const add = ({ ranges, conditions }) => { result.ranges.push(...ranges); result.conditions.push(...conditions); };
    for (const { text: statement } of group.members) {
      const words = statement.split(' ');
      const most = words[0] === 'group-object' ? 2 : 3;
      if (words.length > most) throw new Unusable(`object-group ${name}: ${statement}`);
      if (words[0] === 'group-object') add(groupAddresses(words[1], next));
      else if (words[0] !== 'network-object') throw new Unusable(`object-group ${name}: ${statement}`);
      else if (words[1] === 'host') add({ ranges: [addressOf(words[2])], conditions: [] });
      else if (words[1] === 'object') add(objectAddresses(words[2]));
      else if (words.length === 2 && objects.has(words[1])) add(objectAddresses(words[1]));
      else add({ ranges: [addressOf(words[1], words[2])], conditions: [] });
    }
    return result;
  };

  const portNumber = (word) => {
    const number = /^\d+$/.test(word ?? '') ? Number(word) : PORTS.get(word);
    if (number === undefined || number > 65535) throw new Unusable(`unknown port ${word}`);
    return number;
  };

  /** Ports at words[at]: {ranges, next}, or null when there is no port expression there. */
  const portsAt = (words, at) => {
    const operator = words[at];
    if (operator === 'eq') return { ranges: [[portNumber(words[at + 1]), portNumber(words[at + 1])]], next: at + 2 };
    if (operator === 'range') {
      const range = [portNumber(words[at + 1]), portNumber(words[at + 2])];
      if (range[0] > range[1]) throw new Unusable(`port range ${range.join(' ')} is reversed`);
      return { ranges: [range], next: at + 3 };
    }
    if (operator === 'lt' || operator === 'gt' || operator === 'neq') {
      const port = portNumber(words[at + 1]);
      const below = port > 0 ? [[0, port - 1]] : [];
      const above = port < 65535 ? [[port + 1, 65535]] : [];
      return { ranges: operator === 'lt' ? below : operator === 'gt' ? above : [...below, ...above], next: at + 2 };
    }
    if (operator === 'object-group' && groups.get(words[at + 1])?.type === 'service' && groups.get(words[at + 1]).portProtocol) {
      return { ranges: portGroup(words[at + 1]), next: at + 2 };
    }
    return null;
  };

  const portGroup = (name, seen = new Set()) => {
    const { group, seen: next } = groupOf(name, 'service', seen);
    return group.members.flatMap(({ text: statement }) => {
      const words = statement.split(' ');
      if (words[0] === 'group-object' && words.length === 2) return portGroup(words[1], next);
      const ports = words[0] === 'port-object' ? portsAt(words, 1) : null;
      if (!ports || ports.next !== words.length) throw new Unusable(`object-group ${name}: ${statement}`);
      return ports.ranges;
    });
  };

  const protocolsOf = (word) => {
    if (word === 'ip') return ['any'];
    if (word === 'tcp-udp') return [6, 17];
    const number = /^\d+$/.test(word) ? Number(word) : PROTOCOLS.get(word);
    if (number === undefined || number > 255) throw new Unusable(`unknown protocol ${word}`);
    return [number === 0 ? 'any' : number];
  };

  const icmpTerm = (protocol, type, code) => {
    const number = /^\d+$/.test(type) ? Number(type) : (protocol === 58 ? ICMP6 : ICMP4).get(type);
    if (number === undefined || number > 255 || (code !== undefined && !(/^\d+$/.test(code) && Number(code) <= 255))) throw new Unusable(`unknown ICMP type ${type} ${code ?? ''}`);
    return term(protocol, { icmp: { type: number, code: code === undefined ? null : Number(code) } });
  };

  const crossTerms = (protocol, sourceRanges, destinationRanges) => (sourceRanges ?? [null]).flatMap((sourcePorts) => (destinationRanges ?? [null]).map((destinationPorts) => {
    if ((sourcePorts || destinationPorts) && ![6, 17, 132].includes(protocol)) throw new Unusable('ports on a protocol without ports');
    return term(protocol, { sourcePorts, destinationPorts });
  }));

  /** "tcp source eq 1 destination eq 2", "icmp echo 0": the body of a service object or service-object line. */
  const serviceTerms = (words) => {
    if (words[0] === 'object') return objectTerms(words[1]);
    const protocols = protocolsOf(words[0]);
    let at = 1;
    if (protocols[0] === 1 || protocols[0] === 58) {
      if (words.length === 1) return [term(protocols[0])];
      if (words.length > 3) throw new Unusable(words.join(' '));
      return [icmpTerm(protocols[0], words[1], words[2])];
    }
    let sourceRanges = null;
    let destinationRanges = null;
    while (at < words.length) {
      // Without "source" or "destination" a port is a destination port.
      const side = words[at] === 'source' || words[at] === 'destination' ? words[at++] : 'destination';
      const ports = portsAt(words, at);
      if (!ports || (side === 'source' ? sourceRanges : destinationRanges)) throw new Unusable(words.join(' '));
      if (side === 'source') sourceRanges = ports.ranges;
      else destinationRanges = ports.ranges;
      at = ports.next;
    }
    return protocols.flatMap((protocol) => crossTerms(protocol, sourceRanges, destinationRanges));
  };

  const objectTerms = (name, lenient = false) => {
    const object = objects.get(name);
    if (!object || object.kind !== 'service') throw new Unusable(`undefined service object ${name}`);
    const words = bodyOf(name, object, /^service /, lenient).text.split(' ');
    if (words[0] !== 'service' || words[1] === 'object') throw new Unusable(`service object ${name}`);
    return serviceTerms(words.slice(1));
  };

  /** Terms of a service or protocol object-group used in the protocol position of an ACE. */
  const groupTerms = (name, seen = new Set()) => {
    const { group, seen: next } = groupOf(name, null, seen);
    if (group.type !== 'service' && group.type !== 'protocol') throw new Unusable(`object-group ${name} is not a service or protocol group`);
    if (group.portProtocol) throw new Unusable(`port group ${name} used as a protocol`);
    return group.members.flatMap(({ text: statement }) => {
      const words = statement.split(' ');
      if (words[0] === 'group-object' && words.length === 2) return groupTerms(words[1], next);
      if (words[0] === 'protocol-object' && words.length === 2) return protocolsOf(words[1]).map((protocol) => term(protocol));
      if (words[0] === 'service-object') return serviceTerms(words.slice(1));
      throw new Unusable(`object-group ${name}: ${statement}`);
    });
  };

  const icmpGroup = (protocol, name, seen = new Set()) => {
    const { group, seen: next } = groupOf(name, 'icmp-type', seen);
    return group.members.flatMap(({ text: statement }) => {
      const words = statement.split(' ');
      if (words[0] === 'group-object' && words.length === 2) return icmpGroup(protocol, words[1], next);
      if (words[0] === 'icmp-object' && words.length === 2) return [icmpTerm(protocol, words[1])];
      throw new Unusable(`object-group ${name}: ${statement}`);
    });
  };

  // ---- Access lists ----
  // What says who a user or security group is.
  const identitySources = blocks.filter((block) => /^(user-identity|cts) /.test(block.text)).flatMap(blockLines);
  /** One address at words[at]. Returns {ranges, conditions, next}. */
  const addressAt = (words, at, line) => {
    const word = words[at];
    const done = (value, next) => ({ ...value, next });
    if (word === 'any') return done({ ranges: [ANY4, ANY6], conditions: [] }, at + 1);
    if (word === 'any4') return done({ ranges: [ANY4], conditions: [] }, at + 1);
    if (word === 'any6') return done({ ranges: [ANY6], conditions: [] }, at + 1);
    if (word === 'host') return done({ ranges: [addressOf(words[at + 1])], conditions: [] }, at + 2);
    if (word === 'object') return done(objectAddresses(words[at + 1]), at + 2);
    if (word === 'object-group') return done(groupAddresses(words[at + 1]), at + 2);
    if (word === 'interface') {
      const { link } = linkOf(words[at + 1]);
      const ranges = link.addresses.map(({ family, value }) => ({ family, low: value, high: value }));
      const conditions = link.dynamicAddress ? [condition(`asa:interface-address:${closure(link.name)}`, `address of ${link.name}`, line)] : [];
      return done({ ranges, conditions }, at + 2);
    }
    if (resolve(word ?? '').includes(':')) return done({ ranges: [addressOf(word)], conditions: [] }, at + 1);
    return done({ ranges: [addressOf(word, words[at + 1] ?? '')], conditions: [] }, at + 2);
  };

  /** A user or security-group qualifier at words[at] narrows the rule. */
  const identityAt = (words, at, line, lists) => {
    let next = at;
    while (['user', 'user-group', 'object-group-user', 'security-group', 'object-group-security'].includes(words[next])) {
      const length = words[next] === 'security-group' ? 3 : 2;
      const statement = words.slice(next, next + length).join(' ');
      lists.push([condition(`asa:identity:${closure([statement, ...identitySources])}`, statement, line, { real: true })]);
      next += length;
    }
    return next;
  };

  /** The match of "permit|deny ..." words that follow "access-list NAME extended". */
  const aceMatch = (words, line) => {
    const narrowing = [];
    let at = 0;
    let terms = null;
    let protocols = null;
    if (words[at] === 'object') { terms = objectTerms(words[at + 1]); at += 2; }
    else if (words[at] === 'object-group') {
      const group = groups.get(words[at + 1]);
      if (group?.type === 'protocol') protocols = groupTerms(words[at + 1]).map((each) => each.protocol);
      else terms = groupTerms(words[at + 1]);
      at += 2;
    } else protocols = protocolsOf(words[at++] ?? '');

    at = identityAt(words, at, line, narrowing);
    const source = addressAt(words, at, line);
    at = source.next;
    let sourcePorts = protocols ? portsAt(words, at) : null;
    // "object-group X" here can be a source port group or the destination network group.
    if (sourcePorts) at = sourcePorts.next;
    at = identityAt(words, at, line, narrowing);
    const destination = addressAt(words, at, line);
    at = destination.next;
    const destinationPorts = protocols ? portsAt(words, at) : null;
    if (destinationPorts) at = destinationPorts.next;

    let icmp = null;
    const icmpProtocol = protocols?.length === 1 && (protocols[0] === 1 || protocols[0] === 58) ? protocols[0] : null;
    if (icmpProtocol && at < words.length && !['log', 'time-range', 'inactive'].includes(words[at])) {
      if (words[at] === 'object-group') { icmp = icmpGroup(icmpProtocol, words[at + 1]); at += 2; }
      else {
        const code = /^\d+$/.test(words[at + 1] ?? '') ? words[at + 1] : undefined;
        icmp = [icmpTerm(icmpProtocol, words[at], code)];
        at += code === undefined ? 1 : 2;
      }
    }
    if (words[at] === 'log') {
      at++;
      if (words[at] === 'disable' || words[at] === 'default') at++;
      else {
        if (LOG_LEVEL.test(words[at] ?? '')) at++;
        if (words[at] === 'interval' && /^\d+$/.test(words[at + 1] ?? '')) at += 2;
      }
    }
    if (words[at] === 'time-range') {
      const block = timeRanges.get(words[at + 1]);
      if (!block) throw new Unusable(`undefined time-range ${words[at + 1]}`);
      const statements = block.children.map((child) => child.text).filter((each) => !each.startsWith('description '));
      const schedule = scheduleOf(statements);
      // The shared form leaves clocks and time zones out, hence an assumption.
      if (schedule !== '') {
        const key = schedule ? `schedule:${schedule}` : `asa:schedule:${closure([...zoneTexts, ...statements])}`;
        const recurring = statements.length > 0 && statements.every((each) => each.startsWith('periodic '));
        narrowing.push([condition(key, `time range ${words[at + 1]}`, block.line, { assumption: Boolean(schedule), ...(recurring && { real: true }) })]);
      }
      at += 2;
    }
    if (at < words.length) throw new Unusable(`unexpected "${words.slice(at).join(' ')}"`);

    const side = ({ ranges, conditions }) => {
      // An IPv4-only or IPv6-only name keeps the shared key only when it can stand for one IP version alone.
      const versioned = conditions.filter((each) => each.version);
      const alone = versioned.length === 1 && conditions.length === 1 && !ranges.length;
      return {
        list: addresses(ranges, conditions.map(({ version: only, ...rest }) => (only && !alone ? { ...rest, key: `asa:v${only}:${rest.key}` } : rest))),
        families: alone ? [versioned[0].version] : [4, 6],
      };
    };
    const from = side(source);
    const to = side(destination);
    return {
      families: from.families.filter((family) => to.families.includes(family)),
      source: from.list,
      destination: to.list,
      destinationView: 'translated',
      dnat: 'either',
      services: services(terms ?? icmp ?? protocols.flatMap((protocol) => crossTerms(protocol, sourcePorts?.ranges, destinationPorts?.ranges))),
      conditions: narrowing,
    };
  };

  /** Rules of one access list. ASA numbers every line of the list, remarks and inactive entries included. */
  const aclRules = (name, inLinks, outLinks, suffix = '') => acls.get(name).flatMap((block, index) => {
    const words = block.text.split(' ').slice(2);
    if (words[0] === 'line') words.splice(0, 2);
    // "object inactive" names an object; it is not the keyword.
    if (words[0] === 'remark' || (words.at(-1) === 'inactive' && !['object', 'object-group', 'time-range'].includes(words.at(-2)))) return [];
    const rule = { name: `${name} line ${index + 1}${suffix}`, lines: [block.line], in: inLinks, out: outLinks, match: anyMatch(), action: 'drop', snat: null, unread: [] };
    const action = words[0] === 'extended' ? words[1] : null;
    try {
      if (action !== 'permit' && action !== 'deny') throw new Unusable('not an extended access list entry');
      rule.action = action === 'permit' ? 'permit' : 'drop';
      rule.match = aceMatch(words.slice(2), block.line);
    } catch (error) {
      if (!(error instanceof Unusable)) throw error;
      rule.match.destinationView = 'translated';
      rule.unread.push(unreadEntry(block.line, shown(words.join(' '), `access-list ${name}`), block.text));
    }
    return [rule];
  });

  // ---- Everything else at the top level ----
  const natLines = [];
  const bindings = [];
  const cryptoLines = [];
  // Statements from the families in NO_EFFECT that can still drop transit traffic.
  const reachesTransit = (statement) => /^threat-detection .*\bshun\b/.test(statement) || /^ip audit (interface|.*\b(drop|reset)\b)/.test(statement);
  let interInterface = false;
  let permitVpn = true;
  for (const block of blocks) {
    const { line, text: statement } = block;
    const words = statement.split(' ');
    let match;
    if (/^(crypto|tunnel-group|group-policy|webvpn|ip local pool)\b/.test(statement)) cryptoLines.push(block);
    if (/^crypto (dynamic-)?map .* set reverse-route/.test(statement)) notUnderstood(line, 'crypto map: set reverse-route …', 'routes', statement);
    // A record with more than its name can deny or filter VPN sessions.
    if (statement.startsWith('dynamic-access-policy-record ') && block.children.some((child) => !/^(description|user-message|priority) /.test(child.text))) {
      notUnderstood(line, shown(statement), 'policy', blockLines(block));
    }
    if (block.children.some((child) => /^vpn-filter (?!none)/.test(child.text)) || /^username .*vpn-filter/.test(statement)) notUnderstood(line, COMMAND_WORDS.has(words[0]) ? `${words[0]} ${words[1]}: vpn-filter …` : 'vpn-filter …', 'policy', blockLines(block));

    if (/^(:|ASA Version|PIX Version|Cryptochecksum|interface |object |object-group |hostname )/.test(statement)) {
      if (words[0] === 'hostname') firewall.name = words[1];
    } else if (words[0] === 'nat') natLines.push(block);
    else if (words[0] === 'access-group') {
      if ((match = /^access-group (\S+) global$/.exec(statement))) bindings.push({ line, statement, acl: match[1], direction: 'global' });
      else if ((match = /^access-group (\S+) (in|out) interface (\S+)( .*)?$/.exec(statement))) {
        if (match[4] === ' control-plane') continue;
        if (match[4]) notUnderstood(line, shown(statement), 'policy', statement);
        bindings.push({ line, statement, acl: match[1], direction: match[2], link: match[3] });
      } else notUnderstood(line, shown(statement), 'policy', statement);
    } else if (statement === 'same-security-traffic permit inter-interface') interInterface = true;
    else if (statement === 'same-security-traffic permit intra-interface') {
      firewall.notCompared.push({ what: 'traffic that leaves by the link it came in on (same-security-traffic permit intra-interface)', lines: [line] });
    }
    else if (statement === 'no sysopt connection permit-vpn') permitVpn = false;
    else if (/^(no )?sysopt (noproxyarp|connection (?!permit-vpn)|radius|uauth|traffic)/.test(statement) || /^(no )?arp /.test(statement)) {
      if (/ alias$|noproxyarp|permit-nonconnected/.test(statement)) firewall.notCompared.push({ what: 'proxy ARP', lines: [line] });
    } else if (words[0] === 'sysopt') { if (statement !== 'sysopt connection permit-vpn') notUnderstood(line, shown(statement), 'policy', statement); }
    else if (words[0] === 'route' || statement.startsWith('ipv6 route ')) {
      const rest = words.slice(words[0] === 'route' ? 1 : 2);
      readRoute(rest, words[0] === 'route' ? 4 : 6, line, statement);
    } else if (/^(ipv6 )?router /.test(statement)) firewall.learnsRoutes = { ...firewall.learnsRoutes, yes: true, why: `${/^(ipv6 )?router( (ospf|rip|eigrp|bgp|isis))?/.exec(statement)[0]} is configured` };
    else if (/^logging host \S+ \S+ (tcp|6)\b/.test(statement)) firewall.notCompared.push({ what: 'new sessions refused while a TCP log server is down', lines: [line] });
    else if (/^service-policy /.test(statement)) firewall.notCompared.push({ what: 'inspection and connection limits (service-policy)', lines: [line] });
    else if (/^ip verify reverse-path /.test(statement)) firewall.notCompared.push({ what: 'reverse-path checks', lines: [line] });
    else if (/^filter /.test(statement)) firewall.notCompared.push({ what: 'URL and content filtering', lines: [line] });
    else if (reachesTransit(statement) || !NO_EFFECT.test(statement)) notUnderstood(line, shown(statement), 'policy', blockLines(block));
  }

  // ---- what decides which routes are learned ----
  if (firewall.learnsRoutes.yes) {
    const protocols = blocks.filter((block) => /^((ipv6 )?router|route-map|(ipv6 )?prefix-list|as-path access-list|community-list) /.test(block.text));
    // Per interface: where a route comes from by DHCP or PPPoE, and what the routing protocols are told there.
    const onInterfaces = blocks.filter((block) => block.text.startsWith('interface ')).flatMap((block) => {
      const nameif = block.children.map((child) => /^nameif (\S+)$/.exec(child.text)?.[1]).find(Boolean);
      return block.children.filter((child) => /^(ip address (dhcp|pppoe)|ipv6 address (autoconfig|dhcp)|(dhcp|pppoe) client route|(ipv6 )?(ospf|rip|isis|router|enable)\b)/.test(child.text))
        .map((child) => ({ line: child.line, text: `${nameif}: ${child.text}` }));
    });
    const lines = [...protocols.flatMap((block) => [block, ...block.children]), ...onInterfaces];
    // Far too many things can change what is learned to list them: the key is the whole config but what surely cannot.
    const without = /^(:|ASA Version|PIX Version|Cryptochecksum|hostname |username |user-identity |enable password|passwd |logging |time-range |access-list |object |object-group |nat |access-group (?!.* control-plane$))/;
    const remark = /^(description |neighbor \S+ description |access-list \S+ (line \d+ )?remark )/;
    const rest = blocks.filter((block) => !without.test(block.text)).flatMap(blockLines).filter((text) => !remark.test(text));
    // What the remaining lines name, such as an access list in a route map, comes back with them.
    const key = `asa:${JSON.stringify(JSON.parse(closure(rest)).filter((text) => !remark.test(text)))}`;
    firewall.learnsRoutes = { ...firewall.learnsRoutes, key, lines: lines.map((each) => each.line).sort((a, b) => a - b) };
  }

  function readRoute(rest, family, line, statement) {
    const [name, destination] = rest;
    const mask = family === 4 ? rest[2] : undefined;
    let [gateway, ...options] = rest.slice(family === 4 ? 3 : 2);
    let preference = 1;
    if (/^\d{1,3}$/.test(options[0] ?? '')) { preference = Number(options[0]); options = options.slice(1); }
    if (options[0] === 'track' && options.length === 2) {
      firewall.notCompared.push({ what: 'route tracking: a tracked route is taken to be up', lines: [line] });
      options = [];
    }
    if (name === 'vrf') { notUnderstood(line, shown(statement), 'routes', statement); return; }
    // With VRFs, a route of an interface in another table is not part of this comparison.
    if (vrfs.length && nameifs.has(name) && !interfaces.has(name)) return;
    try {
      const out = name === 'Null0' ? 'drop' : linkOf(name).link.name;
      const range = addressOf(destination, mask);
      // "tunneled" is a default for decrypted VPN traffic only, so it is no ordinary route.
      if (range.family !== family || options[0] === 'tunneled') throw new Unusable(statement);
      const length = family === 4 && mask !== undefined ? maskLength(mask) : parsePrefix(resolve(destination)).length;
      const hop = gateway === undefined ? null : parseIp(resolve(gateway));
      if (gateway !== undefined && !hop && out !== 'drop') throw new Unusable(statement);
      // A tunnel is point to point, so its gateway does not choose where the packet goes.
      const nextHop = out === 'drop' || interfaces.get(out).link.kind === 'tunnel' || !hop ? null : formatIp(hop);
      firewall.routes.push({ family, prefix: { family, value: range.low, length }, out, nextHop, preference, lines: [line] });
      if (options.length) notUnderstood(line, shown(statement), 'routes', statement);
    } catch (error) {
      if (!(error instanceof Unusable)) throw error;
      notUnderstood(line, shown(statement), 'routes', statement);
    }
  }

  const fqdnLines = blocks.flatMap((block) => block.children.filter((child) => child.text.startsWith('fqdn ')).map((child) => child.line));
  if (fqdnLines.length) firewall.notCompared.push({ what: 'which name servers resolve FQDN objects', lines: fqdnLines });

  // How equal routes share traffic: traffic zones and their members, and the number of paths.
  const sharing = blocks.flatMap((block) => (/^zone /.test(block.text) ? [block.text]
    : block.children.filter((child) => /^(zone-member|maximum-paths) /.test(child.text)).map((child) => `${block.text}: ${child.text}`)));
  firewall.tieKey = `asa:${JSON.stringify(sharing.sort())}`;

  if (steering.length) {
    firewall.steersTraffic = { yes: true, why: 'policy-based routing (policy-route)', key: `asa:${closure(steering.map((each) => each.text))}`, lines: steering.map((each) => each.line) };
  }

  // ---- NAT ----
  /** The addresses a NAT operand stands for. */
  const natRanges = (word, interfaceName) => {
    if (word === 'any') return [ANY4, ANY6];
    if (word === 'interface') {
      if (interfaceName === 'any' || linkOf(interfaceName).link.dynamicAddress) throw new Unusable('NAT to an interface address that is not fixed');
      const found = interfaceAddress(interfaceName, 4);
      if (!found) throw new Unusable(`no address on ${interfaceName}`);
      return [found];
    }
    const found = groups.has(word) ? groupAddresses(word) : objects.has(word) ? objectAddresses(word, true) : { ranges: [addressOf(word)], conditions: [] };
    if (found.conditions.length || !found.ranges.length) throw new Unusable(`NAT of ${word}`);
    return found.ranges;
  };

  /** Pieces that turn `from` into `to`, one to one. */
  const pieces = (from, to) => {
    if (isIdentity(from, to)) return from.map(({ family, low, high }) => ({ family, low, high, toLow: low }));
    if (from.length !== 1 || to.length !== 1 || from[0].family !== to[0].family || sizeOf(from[0]) !== sizeOf(to[0])) {
      throw new Unusable('static NAT between address sets of different shape');
    }
    return [{ family: from[0].family, low: from[0].low, high: from[0].high, toLow: to[0].low }];
  };

  const portService = (name) => {
    const [only, ...more] = objectTerms(name, true);
    const side = only.destinationPorts ? 'destination' : 'source';
    const ports = only[`${side}Ports`];
    if (more.length || !ports || ports[0] !== ports[1] || (only.sourcePorts && only.destinationPorts)) throw new Unusable(`NAT service object ${name}`);
    return { protocol: only.protocol, side, port: ports[0] };
  };

  const interfacePair = (word, statement) => {
    const match = /^\(([^,()]+),([^,()]+)\)$/.exec(word ?? '');
    if (!match) throw new Unusable(statement);
    return match.slice(1).map((name) => (name === 'any' ? 'any' : linkOf(name).link.name));
  };

  /** "dynamic REAL ..." : the source translation. */
  const dynamicTo = (words, at, mappedName) => {
    let next = at;
    let poolName = null;
    let useInterface = false;
    let ipv6 = false;
    if (words[next] === 'pat-pool') { poolName = words[next + 1]; next += 2; }
    else if (words[next] !== 'interface') poolName = words[next++];
    if (poolName) while (['round-robin', 'extended', 'flat', 'include-reserve'].includes(words[next])) next++;
    if (words[next] === 'interface') {
      useInterface = true;
      next++;
      if (words[next] === 'ipv6') { ipv6 = true; next++; }
    }
    // Which of pool and interface address a session gets depends on how full the pool is.
    if (poolName && useInterface) throw new Unusable('pool with interface fallback');
    if (useInterface) return { to: { kind: 'egress-address', ranges: [], map: [] }, families: [ipv6 ? 6 : 4], next, mappedName };
    const ranges = natRanges(poolName, mappedName);
    return { to: { kind: 'pool', ranges, map: [] }, families: [...new Set(ranges.map((range) => range.family))], next };
  };

  /** A "nat" line from the top level, as one parsed rule. */
  const manualNat = (statement) => {
    const words = statement.split(' ').slice(1);
    const [real, mapped] = words[0]?.startsWith('(') ? interfacePair(words[0], statement) : ['any', 'any'];
    let at = words[0]?.startsWith('(') ? 1 : 0;
    if (words[at] === 'after-auto') at++;
    if (words[at] !== 'source' || (words[at + 1] !== 'static' && words[at + 1] !== 'dynamic')) throw new Unusable(statement);
    const rule = { real, mapped, type: words[at + 1], realSource: natRanges(words[at + 2], real), destination: null, ports: null, unidirectional: false, routeLookup: false };
    at += 3;
    if (rule.type === 'static') {
      rule.mappedSource = words[at] === 'any' && words[at - 1] === 'any' ? rule.realSource : natRanges(words[at], mapped);
      at++;
    } else {
      Object.assign(rule, dynamicTo(words, at, mapped));
      at = rule.next;
    }
    if (words[at] === 'destination') {
      if (words[at + 1] !== 'static') throw new Unusable(statement);
      // Written mapped first: what the source side sees, then the real address.
      rule.destination = { mapped: natRanges(words[at + 2], real), real: natRanges(words[at + 3], mapped) };
      at += 4;
    }
    while (at < words.length) {
      const word = words[at++];
      if (word === 'service') {
        const [first, second] = [portService(words[at]), portService(words[at + 1])];
        at += 2;
        if (first.side !== second.side || first.protocol !== second.protocol) throw new Unusable(statement);
        // Source ports are written real then mapped; destination ports mapped then real.
        rule.ports = first.side === 'source'
          ? { side: 'source', protocol: first.protocol, real: first.port, mapped: second.port }
          : { side: 'destination', protocol: first.protocol, mapped: first.port, real: second.port };
        if (rule.ports.side === 'destination' && !rule.destination) throw new Unusable(statement);
      } else if (word === 'unidirectional') rule.unidirectional = true;
      else if (word === 'route-lookup') rule.routeLookup = true;
      else if (word === 'description') break;
      else if (word !== 'dns' && word !== 'no-proxy-arp') rule.unknownOption = true;
    }
    return rule;
  };

  /** The "nat" line inside an object network. */
  const objectNat = (name, statement) => {
    const words = statement.split(' ').slice(1);
    const [real, mapped] = interfacePair(words[0], statement);
    const type = words[1];
    const rule = { real, mapped, type, realSource: objectAddresses(name, true).ranges, destination: null, ports: null, unidirectional: false, routeLookup: false };
    if (!rule.realSource.length) throw new Unusable(statement);
    let at = 2;
    if (type === 'static') {
      let word = words[at++];
      if (word === 'interface' && words[at] === 'ipv6') throw new Unusable(statement);
      rule.mappedSource = natRanges(word, mapped);
      // An address written in the line takes the netmask of the real subnet.
      const [only, ...more] = rule.realSource;
      if (!more.length && word !== 'interface' && !objects.has(word) && !groups.has(word) && objects.get(name).body.some((each) => each.text.startsWith('subnet '))) {
        const [{ family, low }] = rule.mappedSource;
        if (low % (sizeOf(only) + 1n) !== 0n) throw new Unusable(`${word} does not start a subnet of that size`);
        rule.mappedSource = [{ family, low, high: low + sizeOf(only) }];
      }
    } else if (type === 'dynamic') {
      Object.assign(rule, dynamicTo(words, at, mapped));
      at = rule.next;
    } else throw new Unusable(statement);
    while (at < words.length) {
      const word = words[at++];
      if (word === 'service' && type === 'static') {
        const [protocol] = protocolsOf(words[at]);
        if (![6, 17, 132].includes(protocol)) throw new Unusable(statement);
        rule.ports = { side: 'source', protocol, real: portNumber(words[at + 1]), mapped: portNumber(words[at + 2]) };
        at += 3;
      } else if (word === 'route-lookup') rule.routeLookup = true;
      else if (word !== 'dns' && word !== 'no-proxy-arp') rule.unknownOption = true;
    }
    return rule;
  };

  const parsedNat = [];
  // NAT order matters, so these keys are shared only with an identical NAT table.
  const natTable = [...natLines.map((block) => block.text), ...[...objects.values()].flatMap((object) => object.nat.map((each) => `object ${object.name} ${each.text}`))];
  const natNotUnderstood = (line, statement, section, place) => notUnderstood(line, shown(statement, place), 'nat', [`section ${section}`, statement, 'in', ...natTable]);
  // Free text must not be read as keywords.
  const withoutDescription = (statement) => statement.split(' description ')[0];
  const addNat = (name, section, line, statement, parse, place) => {
    if (withoutDescription(statement).split(' ').includes('inactive')) return;
    try {
      const rule = parse();
      // What was read is kept; the option may still change what the rule does.
      if (rule.unknownOption) natNotUnderstood(line, statement, section, place);
      if (rule.type === 'static') {
        const families = (ranges) => [...new Set(ranges.map((range) => range.family))].sort().join();
        if (families(rule.realSource) !== families(rule.mappedSource)) throw new Unusable('NAT between IPv4 and IPv6');
        rule.sourceMap = pieces(rule.realSource, rule.mappedSource);
        rule.families = [...new Set(rule.realSource.map((range) => range.family))];
      }
      if (rule.destination) rule.destinationMap = pieces(rule.destination.mapped, rule.destination.real);
      parsedNat.push({ ...rule, name, section, line });
    } catch (error) {
      if (!(error instanceof Unusable)) throw error;
      natNotUnderstood(line, statement, section, place);
    }
  };

  const unproxied = [...natLines, ...[...objects.values()].flatMap((object) => object.nat)].filter((each) => withoutDescription(each.text).split(' ').includes('no-proxy-arp'));
  if (unproxied.length) firewall.notCompared.push({ what: 'proxy ARP', lines: unproxied.map((each) => each.line) });
  const manual = natLines.map((block, index) => ({ ...block, index, section: / after-auto /.test(withoutDescription(block.text)) ? 3 : 1 }));
  const addManual = (section) => manual.filter((each) => each.section === section).forEach((each) => {
    addNat(`${section === 1 ? 'manual' : 'after-auto'} nat ${each.index + 1}`, section, each.line, each.text, () => manualNat(each.text));
  });
  addManual(1);
  // Object NAT: static first, then fewest real addresses, lowest address, object name.
  const count = (object) => {
    try {
      const { ranges } = objectAddresses(object.name, true, false);
      return { size: ranges.reduce((sum, range) => sum + sizeOf(range) + 1n, 0n), low: ranges[0]?.low ?? 0n };
    } catch (error) {
      if (!(error instanceof Unusable)) throw error;
      return { size: 0n, low: 0n };
    }
  };
  const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  [...objects.values()].filter((object) => object.nat.length)
    .map((object) => ({ object, dynamic: object.nat.at(-1).text.split(' ')[2] === 'dynamic' ? 1 : 0, ...count(object) }))
    .sort((a, b) => a.dynamic - b.dynamic || compare(a.size, b.size) || compare(a.low, b.low) || compare(a.object.name, b.object.name))
    .forEach(({ object }) => {
      // Cisco allows one NAT rule per object and does not say what a second line does; the later one is read.
      for (const { line, text: statement } of object.nat.slice(0, -1)) natNotUnderstood(line, statement, 2, `object ${object.name}`);
      const { line, text: statement } = object.nat.at(-1);
      addNat(`object nat ${object.name}`, 2, line, statement, () => objectNat(object.name, statement), `object ${object.name}`);
    });
  addManual(3);
  for (const [{ line, text: stray }, name] of strayLines) natNotUnderstood(line, stray, 2, `object ${name}`);

  /*
   * Which match ends which search. Source: Cisco, "NAT Basics", "NAT Rule Order":
   * https://www.cisco.com/c/en/us/td/docs/security/asa/asa922/configuration/firewall/asa-922-firewall-config/nat-basics.html
   *
   * A manual (twice) rule matches a new session in one of two directions:
   *   forward: in on the real interface, source in the real source, and destination in the mapped destination if the
   *            rule has one (it then chooses the mapped interface), else routed to the mapped interface.
   *   reverse: static rules that are not unidirectional. In on the mapped interface, destination in the mapped source,
   *            source in the real destination if the rule has one. It chooses the real interface.
   * An object rule has a source half (forward) and, if static, a destination half (reverse).
   * With route-lookup a rule chooses no interface and applies only where the route table already agrees.
   *
   * Section 1, manual rules: first match in the order written. It settles source AND destination: nothing below in
   *   section 1, nothing in section 2 and nothing in section 3 translates either of them.
   *   One rule settles both or neither: a rule with no destination adds no source to a session that another manual
   *   rule has translated.
   *   The page does not settle one case: a rule with no destination whose interfaces do not fit the route of the
   *   destination as it arrived, but do after an object rule has translated it back. That traffic is "can't tell".
   * Section 2, object rules: source and destination may be translated by two different rules. The destination takes
   *   the first destination half that matches; the source then takes the first source half that matches and leads to
   *   the interface the session leaves by. A match of either half ends the search for section 3, for both addresses.
   *   It does not end the search in section 2 for the other half.
   * Section 3, after-auto manual rules: first match in the order written, settling both, as in section 1.
   *
   * In the model, a rule with no destination that matches leaves an empty destination rule ("no destination") where
   * a later rule could otherwise still translate the destination: at its own place for sections 1 and 3, and after
   * the last destination rule of section 2 for object rules. It matches exactly what its rule matches: a rule with
   * `service` settles its own protocol and port only.
   */
  // Each rule becomes destination rules (both directions), source rules and reverse-path entries.
  const list = (name) => (name === 'any' ? 'any' : [name]);
  const match = (extra) => ({ ...anyMatch(), ...extra });
  const natMatch = (source, destination, terms, extra = {}) => match({ source: addresses(source), destination: addresses(destination), services: services(terms), ...extra });
  const everything = [ANY4, ANY6];
  const reversePath = [];
  const sourceOnly = [];
  let endOfObjects = null; // where the destination rules of section 3 begin

  const addDestination = (rule, suffix, { ingress, egress, source, map, terms, ports }) => {
    const made = [];
    for (const family of [4, 6]) {
      const own = map.filter((piece) => piece.family === family);
      if (!own.length || !source.some((range) => range.family === family)) continue;
      const name = `${rule.name} ${suffix}${family === 6 ? ' IPv6' : ''}`;
      firewall.dnat.push({
        name,
        lines: [rule.line],
        in: list(ingress),
        // route-lookup: the rule applies only where the route table already agrees.
        originalOut: rule.routeLookup ? list(egress) : 'any',
        match: natMatch(source, own.map(({ low, high }) => ({ family, low, high })), terms, { families: [family] }),
        family,
        map: own.map(({ low, high, toLow }) => ({ low, high, toLow })),
        ports,
        forcesOut: rule.routeLookup || egress === 'any' ? null : egress,
        unread: [],
      });
      made.push(name);
    }
    return made;
  };

  for (const rule of parsedNat) {
    const { real, mapped, ports, destination } = rule;
    if (rule.section === 3) endOfObjects ??= firewall.dnat.length;
    const protocolTerm = (extra) => [ports ? term(ports.protocol, extra) : term('any')];
    const sourceTerms = ports?.side === 'source' ? protocolTerm({ sourcePorts: [ports.real, ports.real] }) : ports ? protocolTerm({ destinationPorts: [ports.mapped, ports.mapped] }) : [term('any')];
    const identity = rule.type === 'static' && isIdentity(rule.realSource, rule.mappedSource);
    const to = rule.type === 'dynamic' ? rule.to : { kind: identity ? 'none' : 'mapped', ranges: [], map: identity ? [] : rule.sourceMap.map(({ low, high, toLow }) => ({ low, high, toLow })) };

    // Forward: real side to mapped side.
    let forward = null;
    if (destination) {
      const portPiece = ports?.side === 'destination' ? [{ low: BigInt(ports.mapped), high: BigInt(ports.mapped), toLow: BigInt(ports.real) }] : [];
      forward = addDestination(rule, '(destination)', { ingress: real, egress: mapped, source: rule.realSource, map: rule.destinationMap, terms: sourceTerms, ports: portPiece });
    } else sourceOnly.push({ rule, terms: sourceTerms, position: rule.section === 2 ? null : firewall.dnat.length });
    firewall.snat.push({
      name: rule.name,
      lines: [rule.line],
      in: list(real),
      out: list(mapped),
      outView: 'final',
      match: natMatch(rule.realSource, destination ? destination.real : everything, ports?.side === 'destination' ? protocolTerm({ destinationPorts: [ports.real, ports.real] }) : sourceTerms, {
        families: rule.families,
        destinationView: 'translated',
        // A manual rule with no destination never adds its source to a session another rule untranslated.
        dnat: forward ?? (rule.section === 2 ? 'either' : 'none'),
      }),
      to,
      unread: [],
    });
    const translatesNothing = identity && (!destination || isIdentity(destination.real, destination.mapped));
    if (rule.unidirectional) {
      reversePath.push({ rule, forward: forward ?? [], reverse: [], identity: translatesNothing });
      continue;
    }

    // Reverse: mapped side to real side. Only static NAT lets the far side start a session.
    let reverse = [];
    if (rule.type === 'static') {
      const back = rule.sourceMap.map(({ family, low, high, toLow }) => ({ family, low: toLow, high: toLow + (high - low), toLow: low }));
      const far = destination ? destination.real : everything;
      const terms = ports?.side === 'source' ? protocolTerm({ destinationPorts: [ports.mapped, ports.mapped] }) : ports ? protocolTerm({ sourcePorts: [ports.real, ports.real] }) : [term('any')];
      const portPiece = ports?.side === 'source' ? [{ low: BigInt(ports.mapped), high: BigInt(ports.mapped), toLow: BigInt(ports.real) }] : [];
      reverse = addDestination(rule, '(reverse)', { ingress: mapped, egress: real, source: far, map: back, terms, ports: portPiece });
      // A manual rule settles the source too, even where it leaves it as it is.
      if (rule.section !== 2 && reverse.length && (!destination || isIdentity(destination.real, destination.mapped))) {
        firewall.snat.push({
          name: `${rule.name} (reverse)`, lines: [rule.line], in: list(mapped), out: list(real), outView: 'final',
          match: match({ dnat: reverse }), to: { kind: 'none', ranges: [], map: [] }, unread: [],
        });
      } else if (destination && !isIdentity(destination.real, destination.mapped)) {
        firewall.snat.push({
          name: `${rule.name} (reverse)`,
          lines: [rule.line],
          in: list(mapped),
          out: list(real),
          outView: 'final',
          match: natMatch(destination.real, rule.realSource, [term('any')], { destinationView: 'translated', dnat: reverse }),
          to: { kind: 'mapped', ranges: [], map: pieces(destination.real, destination.mapped).map(({ low, high, toLow }) => ({ low, high, toLow })) },
          unread: [],
        });
      }
    }
    reversePath.push({ rule, forward: forward ?? [], reverse, identity: translatesNothing });
  }

  // The open case of section 1 (see the comment above): a condition, so those packets are "can't tell".
  const byObjects = firewall.dnat.filter((each) => each.name.startsWith('object nat ')).map((each) => each.name);
  for (const { rule } of sourceOnly) {
    if (rule.section !== 1 || !byObjects.length) continue;
    const at = firewall.snat.findIndex((each) => each.name === rule.name);
    const open = condition('asa:a section 1 NAT rule applies after an object rule translated the destination',
      'a section 1 NAT rule applies to a session whose destination an object rule translated', rule.line);
    firewall.snat.splice(at, 0, { ...firewall.snat[at], name: `${rule.name} (after an object rule)`, match: { ...firewall.snat[at].match, dnat: byObjects, conditions: [[open]] } });
  }

  // Source rules of section 3 that name a destination rule come before those of section 2, so that an object rule
  // never takes the source of a session that a section 3 rule has settled.
  const rank = (entry) => {
    const [, section] = /^(manual|object|after-auto) nat /.exec(entry.name);
    return section === 'manual' ? 0 : section === 'object' ? 2 : Array.isArray(entry.match.dnat) ? 1 : 3;
  };
  firewall.snat.sort((a, b) => rank(a) - rank(b));

  // See "no destination" above. Positions ascend, so inserting from the back keeps them valid.
  for (const { rule, terms, position = null } of sourceOnly.reverse()) {
    const at = position ?? endOfObjects ?? firewall.dnat.length;
    const later = firewall.dnat.slice(at).some((each) => rule.real === 'any' || each.in === 'any' || each.in.includes(rule.real));
    if (!later) continue;
    for (const family of rule.families) {
      firewall.dnat.splice(at, 0, {
        name: `${rule.name} (no destination) IPv${family}`, lines: [rule.line], in: list(rule.real), originalOut: list(rule.mapped),
        match: natMatch(rule.realSource, [family === 4 ? ANY4 : ANY6], terms, { families: [family] }),
        family, map: [], ports: [], forcesOut: null, unread: [],
      });
    }
  }

  // ---- Stages ----
  const drop = { in: 'any', out: 'any', action: 'drop' };
  const permit = { in: 'any', out: 'any', action: 'permit' };
  const inbound = new Map(); // acl -> links
  const outbound = new Map();
  let globalAcl = null;
  for (const binding of bindings) {
    if (vrfs.length && binding.link && !interfaces.has(binding.link)) continue;
    const known = acls.has(binding.acl) && (binding.direction === 'global' || interfaces.has(binding.link));
    if (!known) {
      notUnderstood(binding.line, `access-group ${binding.acl}: names something the config does not define`, 'policy', binding.statement);
      continue;
    }
    if (binding.direction === 'global') globalAcl = binding.acl;
    else {
      const map = binding.direction === 'in' ? inbound : outbound;
      map.set(binding.acl, [...(map.get(binding.acl) ?? []), binding.link]);
    }
  }

  // sysopt connection permit-vpn: decrypted traffic skips interface access lists. Which packets came through
  // a tunnel is not in the header, so the bypass rests on a condition.
  const bypass = [];
  if (permitVpn) {
    const texts = cryptoLines.flatMap((block) => [block.text, ...block.children.map((child) => child.text)]);
    const key = `asa:vpn-decrypted:${closure(texts)}`;
    const vpnCondition = (line) => condition(key, 'the packet arrived through a VPN tunnel (sysopt connection permit-vpn)', line);
    const found = new Map(); // interface -> {line, remoteAccess}
    for (const { line, text: statement, children } of cryptoLines) {
      let hit;
      if ((hit = /^crypto map \S+ interface (\S+)$/.exec(statement))) found.set(hit[1], { line, ...found.get(hit[1]) });
      if ((hit = /^crypto ikev[12] enable (\S+) client-services/.exec(statement))) found.set(hit[1], { line, remoteAccess: true });
      if (statement === 'webvpn') for (const child of children) if ((hit = /^enable (\S+)/.exec(child.text))) found.set(hit[1], { line: child.line, remoteAccess: true });
    }
    for (const [name, info] of interfaces) if (info.protectedTunnel) found.set(name, { line: info.link.lines[0], remoteAccess: true });
    for (const [name, { line, remoteAccess }] of found) {
      if (!interfaces.has(name)) continue;
      // Site-to-site only: the crypto access lists say which addresses the tunnels carry, mirrored.
      let selectors = null;
      if (!remoteAccess) {
        const maps = cryptoLines.filter((block) => new RegExp(`^crypto map \\S+ interface ${name.replace(/[^\w-]/g, '\\$&')}$`).test(block.text)).map((block) => block.text.split(' ')[2]);
        const entries = cryptoLines.filter((block) => maps.includes(block.text.split(' ')[2]) && /^crypto map \S+ \d+ /.test(block.text));
        const matched = entries.map((block) => / match address (\S+)$/.exec(block.text)?.[1]).filter(Boolean);
        if (!entries.some((block) => / ipsec-isakmp dynamic /.test(block.text)) && matched.length) {
          const rules = matched.flatMap((acl) => (acls.has(acl) ? aclRules(acl, 'any', 'any') : [null]));
          if (rules.every((rule) => rule && !rule.unread.length)) selectors = rules.filter((rule) => rule.action === 'permit');
        }
      }
      (selectors ?? [null]).forEach((selector, i) => {
        const wanted = anyMatch();
        // Crypto lists hold mapped addresses: the ones on the wire, which is the original view.
        if (selector) Object.assign(wanted, { source: selector.match.destination, destination: selector.match.source });
        wanted.conditions = [[vpnCondition(line)]];
        bypass.push({ name: `VPN bypass on ${name} ${i + 1}`, lines: [line], in: [name], out: 'any', match: wanted, action: 'permit', snat: null, unread: [] });
      });
    }
  }

  const all = [...interfaces.values()];
  const rules = [...bypass, ...[...inbound].flatMap(([acl, links]) => aclRules(acl, links, 'any'))];
  if (globalAcl) rules.push(...aclRules(globalAcl, 'any', 'any', inbound.has(globalAcl) ? ' (global)' : ''));
  const otherwise = [];
  // Without a global list, an interface with no inbound list follows security levels.
  if (!globalAcl) {
    const withList = new Set([...inbound.values()].flat());
    for (const { link, level } of all) {
      if (withList.has(link.name)) continue;
      const allowed = all.filter((each) => each.link !== link && (each.level < level || (each.level === level && interInterface))).map((each) => each.link.name);
      if (allowed.length) otherwise.push({ in: [link.name], out: allowed, action: 'permit' });
    }
  }
  firewall.stages.push({ rules, otherwise: [...otherwise, drop] });

  if (outbound.size) {
    const links = [...new Set([...outbound.values()].flat())];
    firewall.stages.push({
      rules: [...bypass, ...[...outbound].flatMap(([acl, names_]) => aclRules(acl, 'any', names_))],
      otherwise: [{ in: 'any', out: links, action: 'drop' }, permit],
    });
  }

  // Equal security levels need same-security-traffic even when an access list permits the traffic.
  const blocked = [];
  if (!interInterface) {
    for (const { link, level } of all) {
      const peers = all.filter((each) => each.link !== link && each.level === level).map((each) => each.link.name);
      if (peers.length) blocked.push({ in: [link.name], out: peers, action: 'drop' });
    }
  }
  for (const { link, managementOnly } of all) {
    if (managementOnly) blocked.push({ in: [link.name], out: 'any', action: 'drop' }, { in: 'any', out: [link.name], action: 'drop' });
  }
  if (blocked.length) firewall.stages.push({ rules: [], otherwise: [...blocked, permit] });

  // NAT reverse-path check: a new session is dropped when the reply would hit a translating rule that the
  // session itself did not. Rules are tried in NAT table order.
  const checks = [];
  const ownChecks = []; // a separate stage, so that passing them skips no other rule's check
  const assumed = (key, label, line) => [[condition(`asa:${key}`, label, line)]];
  reversePath.forEach(({ rule, forward, identity }, index) => {
    const check = (suffix, wanted, action) => checks.push({
      name: `reverse path ${rule.name}${suffix}`, lines: [rule.line], in: list(rule.mapped), out: list(rule.real), match: wanted, action, snat: null, unread: [],
    });
    // Sessions that a rule further down untranslates, in either direction, are checked against this one first.
    const later = reversePath.slice(index + 1).flatMap((each) => [...each.reverse, ...each.forward]);
    const port = rule.ports?.side === 'source' ? [term(rule.ports.protocol, { destinationPorts: [rule.ports.real, rule.ports.real] })] : [term('any')];
    const wanted = natMatch(rule.destination ? rule.destination.real : everything, rule.realSource, port, { families: rule.families, destinationView: 'translated' });
    if (rule.unidirectional) {
      // Cisco does not say whether the session a unidirectional rule translates passes the check.
      const own = forward.length
        ? { ...natMatch(rule.realSource, everything, [term('any')], { families: rule.families, destinationView: 'translated' }), dnat: forward }
        : natMatch(rule.realSource, everything, [term('any')], { families: rule.families, destinationView: 'translated' });
      const where = { in: list(rule.real), out: list(rule.mapped), lines: [rule.line], snat: null, unread: [] };
      ownChecks.push({ name: `reverse path ${rule.name} passes`, ...where, action: 'permit', match: { ...own, conditions: assumed('unidirectional passes the reverse-path check', 'a unidirectional NAT session passes the reverse-path check', rule.line) } });
      ownChecks.push({ name: `reverse path ${rule.name} fails`, ...where, action: 'drop', match: own });
    }
    for (const [suffix, dnat] of [['', 'none'], [' (after untranslation)', later]]) {
      if (dnat !== 'none' && !dnat.length) continue;
      const guard = rule.unidirectional
        ? assumed('unidirectional rules take part in the reverse-path check of other sessions', 'a unidirectional NAT rule counts in the reverse-path check', rule.line) : [];
      // An identity rule translates nothing, so it ends the search with a pass.
      check(suffix, { ...wanted, dnat, conditions: guard }, identity ? 'permit' : 'drop');
    }
  });
  for (const rules of [checks, ownChecks]) {
    if (rules.some((check) => check.action === 'drop')) firewall.stages.push({ rules, otherwise: [permit] });
  }

  if (cryptoLines.some((block) => block.text.startsWith('crypto map')) || all.some((info) => info.protectedTunnel)) {
    firewall.notCompared.push({ what: 'which traffic an IPsec tunnel encrypts', lines: cryptoLines.filter((block) => block.text.startsWith('crypto map')).map((block) => block.line) });
  }
  if (timeRanges.size) {
    const zones = blocks.filter((block) => /^clock (timezone|summer-time) /.test(block.text));
    firewall.notCompared.push({ what: 'the clock and time zone, which decide when schedules apply', lines: (zones.length ? zones : [...timeRanges.values()]).map((block) => block.line) });
  }
  const management = blocks.filter((block) => /^(http|ssh|telnet|management-access|icmp) /.test(block.text) || / control-plane$/.test(block.text));
  if (management.length) firewall.notCompared.push({ what: 'traffic to the firewall itself', lines: management.map((block) => block.line) });
  return checkModel(firewall);
}
