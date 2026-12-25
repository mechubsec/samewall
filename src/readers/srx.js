// Junos (SRX) config text to the Firewall model. Based on packetwalk's junos.js (MIT, same author).
// Every statement in a section that affects the outcome is used, has no effect, or is recorded as not understood.

import { ANY4, ANY6, PORT_PROTOCOLS, ReaderError, anyAddress, anyService, newFirewall } from '../model.js';
import { formatIp, parseIp, parsePrefix, rangeOf } from '../ip.js';
import { sharedAppName } from '../app-names.js';

/** Port names Junos accepts in place of numbers. */
const PORT_NAMES = new Map(Object.entries({
  ftp: 21, 'ftp-data': 20, ssh: 22, telnet: 23, smtp: 25, tacacs: 49, domain: 53, tftp: 69, finger: 79,
  http: 80, pop3: 110, ident: 113, nntp: 119, ntp: 123, imap: 143, snmp: 161, snmptrap: 162, bgp: 179,
  ldap: 389, https: 443, syslog: 514, rip: 520, radius: 1812, radacct: 1813,
}));

const PROTOCOL_NAMES = new Map(Object.entries({
  icmp: 1, igmp: 2, ipip: 4, tcp: 6, egp: 8, udp: 17, rsvp: 46, gre: 47, esp: 50, ah: 51,
  icmp6: 58, icmpv6: 58, ospf: 89, pim: 103, vrrp: 112, sctp: 132,
}));

const numberOf = (names, limit) => (word) => (/^\d+$/.test(word ?? '') ? (Number(word) <= limit ? Number(word) : null) : names.get(word) ?? null);
const portNumber = numberOf(PORT_NAMES, 65535);
const protocolNumber = numberOf(PROTOCOL_NAMES, 255);

// ---------------------------------------------------------------- predefined applications

const term = (protocol, ports = null, icmp = null) => ({ protocol, sourcePorts: null, destinationPorts: ports, icmp });
const tcp = (low, high = low) => term(6, [low, high]);
const udp = (low, high = low) => term(17, [low, high]);
const icmp = (protocol, type, code = null) => term(protocol, null, { type, code });
const both = (low, high = low) => [tcp(low, high), udp(low, high)];

/** An application found by RPC program or UUID: which packets those are, a header does not say. */
const rpc = (protocol, id) => ({ protocol, rpc: id });

/** UUIDs of the MS-RPC applications, all TCP. */
const UUIDS = {
  epm: 'e1af8308-5d1f-11c9-91a4-08002b14a0fa',
  'msexchange-directory-rfr': '1544f5e0-613c-11d1-93df-00c04fd7bd09',
  'msexchange-info-store': 'a4f1db00-ca47-1067-b31f-00dd010662da',
  'msexchange-directory-nsp': 'f5cc5a18-4264-101a-8c59-08002b2f8426',
  'wmic-admin': 'a9e69610-b80d-11d0-b9b9-00a0c922e750',
  'wmic-webm-level1login': 'f309ad18-d86a-11d0-a075-00c04fb68820',
  'wmic-webm-objectsink': '7c857801-7381-11cf-884d-00aa004b2e24',
  'wmic-webm-services': '9556dc99-828c-11cf-a37e-00aa003240c7',
  'wmic-webm-callresult': '44aca675-e8fc-11d0-a07c-00c04fb68820',
  'wmic-webm-login-clientid': 'd4781cd6-e5d3-44df-ad94-930efe48a887',
  'wmic-webm-login-helper': '541679ab-2e5f-11d3-b34e-00104bcc4b4a',
  'wmic-webm-refreshing-services': '2c9273e0-1dc3-11d3-b364-00105a1f8177',
  'wmic-webm-remote-refresher': 'f1e9c5b2-f59b-11d2-b362-00105a1f8177',
  'wmic-webm-shutdown': 'f309ad18-d86a-11d0-a075-00c04fb68820',
  'wmic-webm-classobject': 'dc12a681-737f-11cf-884d-00aa004b2e24',
  'wmic-admin2': '29822ab8-f302-11d0-9953-00c04fd919c1',
  'wmic-mgmt': '8bc3f05e-d86b-11d0-a075-00c04fb68820',
  'iis-com-1': 'a9e69612-b80d-11d0-b9b9-00a0c922e750',
  'iis-com-adminbase': '70b51430-b6ca-11d0-b9b9-00a0c922e750',
};

/** Sun RPC program numbers, each as a -tcp and a -udp application. */
const PROGRAMS = {
  portmap: 100000, nfs: 100003, mountd: 100005, ypbind: 100007, status: 100024, ypserv: 100004, rquotad: 100011,
  nlockmgr: 100021, ruserd: 100002, sadmind: 100232, sprayd: 100012, walld: 100008, any: 1610612735,
};

/**
 * Predefined applications, from `show configuration groups junos-defaults applications` on Junos 23.4R2.
 * A name that is missing is unread. An `application-protocol` only picks the ALG for the session, so matching is by
 * protocol, port, ICMP type, RPC program or UUID.
 */
const PREDEFINED = new Map(Object.entries({
  'junos-aol': [tcp(5190, 5193)], 'junos-bgp': [tcp(179)], 'junos-biff': [udp(512)], 'junos-bootpc': [udp(68)],
  'junos-bootps': [udp(67)], 'junos-chargen': [udp(19)], 'junos-cvspserver': [tcp(2401)], 'junos-ftp-data': [tcp(20)],
  'junos-geneve': [udp(6081)], 'junos-gprs-gtp-c': [udp(2123)], 'junos-gprs-gtp-u': [udp(2152)], 'junos-gprs-gtp-v0': [udp(3386)],
  'junos-gtp': [udp(2123)], 'junos-pop3s': [tcp(995)], 'junos-rdp': [tcp(3389)], 'junos-smtps': [tcp(587), tcp(465)],
  'junos-twamp': [tcp(862)], 'junos-vxlan': [udp(4789)],
  'junos-dhcp-client': [udp(68)], 'junos-dhcp-relay': [udp(67)], 'junos-dhcp-server': [udp(67)],
  'junos-discard': [udp(9)], 'junos-dns-tcp': [tcp(53)], 'junos-dns-udp': [udp(53)], 'junos-echo': [udp(7)],
  'junos-finger': [tcp(79)], 'junos-ftp': [tcp(21)], 'junos-gnutella': [udp(6346, 6347)], 'junos-gopher': [tcp(70)],
  'junos-gre': [term(47)],
  'junos-h323': [tcp(1720), udp(1719), tcp(1503), tcp(389), tcp(522), tcp(1731)],
  'junos-http': [tcp(80)], 'junos-http-ext': [tcp(7001)], 'junos-https': [tcp(443)],
  'junos-icmp-all': [term(1)], 'junos-icmp-ping': [icmp(1, 8)],
  'junos-icmp6-all': [term(58)],
  'junos-icmp6-dst-unreach-addr': [icmp(58, 1, 3)], 'junos-icmp6-dst-unreach-admin': [icmp(58, 1, 1)],
  'junos-icmp6-dst-unreach-beyond': [icmp(58, 1, 2)], 'junos-icmp6-dst-unreach-port': [icmp(58, 1, 4)],
  'junos-icmp6-dst-unreach-route': [icmp(58, 1, 0)], 'junos-icmp6-echo-reply': [icmp(58, 129)],
  'junos-icmp6-echo-request': [icmp(58, 128)], 'junos-icmp6-packet-too-big': [icmp(58, 2, 0)],
  'junos-icmp6-param-prob-header': [icmp(58, 4, 0)], 'junos-icmp6-param-prob-nexthdr': [icmp(58, 4, 1)],
  'junos-icmp6-param-prob-option': [icmp(58, 4, 2)], 'junos-icmp6-time-exceed-reassembly': [icmp(58, 3, 1)],
  'junos-icmp6-time-exceed-transit': [icmp(58, 3, 0)],
  'junos-ident': [tcp(113)], 'junos-ike': [udp(500)], 'junos-ike-nat': [udp(4500)], 'junos-imap': [tcp(143)],
  'junos-imaps': [tcp(993)], 'junos-internet-locator-service': [tcp(389)], 'junos-irc': [tcp(6660, 6669)],
  'junos-l2tp': [udp(1701)], 'junos-ldap': [tcp(389)], 'junos-ldp-tcp': [tcp(646)], 'junos-ldp-udp': [udp(646)],
  'junos-lpr': [tcp(515)], 'junos-mail': [tcp(25)], 'junos-mgcp-ca': [udp(2727)], 'junos-mgcp-ua': [udp(2427)],
  'junos-ms-rpc-tcp': [tcp(135)], 'junos-ms-rpc-udp': [udp(135)], 'junos-ms-sql': [tcp(1433)], 'junos-msn': [tcp(1863)],
  'junos-nbds': [udp(138)], 'junos-nbname': [udp(137)], 'junos-netbios-session': [tcp(139)], 'junos-nfs': [udp(111)],
  'junos-nfsd-tcp': [tcp(2049)], 'junos-nfsd-udp': [udp(2049)], 'junos-nntp': [tcp(119)], 'junos-ns-global': [tcp(15397)],
  'junos-ns-global-pro': [tcp(15397)], 'junos-nsm': [udp(69)], 'junos-ntalk': [udp(518), tcp(518)], 'junos-ntp': [udp(123)],
  'junos-ospf': [term(89)], 'junos-pc-anywhere': [udp(5632)], 'junos-ping': [term(1)], 'junos-pingv6': [term(58)],
  'junos-pop3': [tcp(110)], 'junos-pptp': [tcp(1723)], 'junos-printer': [tcp(515)], 'junos-r2cp': [udp(28672)],
  'junos-radacct': [udp(1813)], 'junos-radius': [udp(1812)], 'junos-realaudio': [tcp(554)], 'junos-rip': [udp(520)],
  'junos-rsh': [tcp(514)], 'junos-rtsp': [tcp(554)], 'junos-sccp': [tcp(2000)], 'junos-sctp-any': [term(132)],
  'junos-sip': [udp(5060), tcp(5060)], 'junos-smb': [tcp(139), tcp(445)], 'junos-smb-session': [tcp(445)],
  'junos-smtp': [tcp(25)], 'junos-snmp-agentx': [tcp(705)], 'junos-snpp': [tcp(444)], 'junos-sql-monitor': [udp(1434)],
  'junos-sqlnet-v1': [tcp(1525)], 'junos-sqlnet-v2': [tcp(1521)], 'junos-ssh': [tcp(22)], 'junos-stun': both(3478, 3479),
  'junos-sun-rpc-tcp': [tcp(111)], 'junos-sun-rpc-udp': [udp(111)], 'junos-syslog': [udp(514)], 'junos-tacacs': [tcp(49)],
  'junos-tacacs-ds': [tcp(65)], 'junos-talk': [udp(517), tcp(517)], 'junos-tcp-any': [term(6)], 'junos-telnet': [tcp(23)],
  'junos-tftp': [udp(69)], 'junos-udp-any': [term(17)], 'junos-uucp': [udp(540)], 'junos-vdo-live': [udp(7000, 7010)],
  'junos-vnc': [tcp(5800), tcp(5900)], 'junos-wais': [tcp(210)], 'junos-who': [udp(513)], 'junos-whois': [tcp(43)],
  'junos-winframe': [tcp(1494)], 'junos-wxcontrol': [tcp(3578)], 'junos-x-windows': [tcp(6000, 6063)],
  'junos-xnm-clear-text': [tcp(3221)], 'junos-xnm-ssl': [tcp(3220)],
  'junos-ymsg': [...both(5000, 5010), ...both(5050)],
  ...Object.fromEntries(Object.entries(UUIDS).map(([name, uuid]) => [`junos-ms-rpc-${name}`, [rpc(6, `uuid ${uuid}`)]])),
  'junos-ms-rpc-uuid-any-tcp': [rpc(6, 'uuid ffffffff-ffff-ffff-ffff-ffffffffffff')],
  'junos-ms-rpc-uuid-any-udp': [rpc(17, 'uuid ffffffff-ffff-ffff-ffff-ffffffffffff')],
  ...Object.fromEntries(Object.entries(PROGRAMS).flatMap(([name, program]) => [['tcp', 6], ['udp', 17]]
    .map(([transport, protocol]) => [`junos-sun-rpc-${name}-${transport}`, [rpc(protocol, `program ${program}`)]]))),
}));

const msRpc = (...names) => names.map((name) => `junos-ms-rpc-${name}`);
const sunRpc = (...names) => ['', ...names.map((name) => `-${name}`)].flatMap((name) => [`junos-sun-rpc${name}-tcp`, `junos-sun-rpc${name}-udp`]);

const PREDEFINED_SETS = new Map(Object.entries({
  'junos-cifs': ['junos-netbios-session', 'junos-smb-session'],
  'junos-gprs-gtp': ['junos-gprs-gtp-c', 'junos-gprs-gtp-u', 'junos-gprs-gtp-v0'],
  'junos-mgcp': ['junos-mgcp-ua', 'junos-mgcp-ca'],
  'junos-ms-rpc': msRpc('tcp', 'udp'),
  'junos-ms-rpc-any': msRpc('tcp', 'udp', 'uuid-any-tcp', 'uuid-any-udp'),
  'junos-ms-rpc-iis-com': msRpc('tcp', 'iis-com-1', 'iis-com-adminbase'),
  'junos-ms-rpc-msexchange': msRpc('tcp', 'udp', 'epm', 'msexchange-directory-rfr', 'msexchange-info-store', 'msexchange-directory-nsp'),
  'junos-ms-rpc-wmic': msRpc('tcp', 'wmic-admin', 'wmic-admin2', 'wmic-webm-level1login', 'wmic-mgmt'),
  'junos-routing-inbound': ['junos-bgp', 'junos-rip', 'junos-ldp-tcp', 'junos-ldp-udp'],
  'junos-sun-rpc': sunRpc(),
  'junos-sun-rpc-any': sunRpc('any'),
  'junos-sun-rpc-mountd': sunRpc('portmap', 'mountd'),
  'junos-sun-rpc-nfs': sunRpc('portmap', 'nfs'),
  'junos-sun-rpc-nfs-access': sunRpc('portmap', 'nfs', 'mountd'),
  'junos-sun-rpc-nlockmgr': sunRpc('portmap', 'nlockmgr'),
  'junos-sun-rpc-portmap': sunRpc('portmap'),
  'junos-sun-rpc-rquotad': sunRpc('portmap', 'rquotad'),
  'junos-sun-rpc-ruserd': sunRpc('portmap', 'ruserd'),
  'junos-sun-rpc-sadmind': sunRpc('portmap', 'sadmind'),
  'junos-sun-rpc-sprayd': sunRpc('portmap', 'sprayd'),
  'junos-sun-rpc-status': sunRpc('portmap', 'status'),
  'junos-sun-rpc-walld': sunRpc('portmap', 'walld'),
  'junos-sun-rpc-ypbind': sunRpc('portmap', 'ypbind'),
  'junos-sun-rpc-ypserv': sunRpc('portmap', 'ypserv'),
}));

// ---------------------------------------------------------------- statements

const PROMPT = /^\s*[\w.-]+@[\w.-]+(?::[\w./-]+)?[>#%]\s?/;
const NOISE = /^\s*(\{(primary|secondary|master|backup|linecard)[^}]*\}|\[edit[^\]]*\]|---\(more.*\)---|show\s.*)?\s*$/;

// Applying these depends on their order; ignoring one would give a different config the same reading.
const EDIT_VERBS = new Set(['delete', 'insert', 'rename', 'copy', 'replace', 'activate', 'wildcard', 'load']);

// What is shown of a statement is its path: never a value, which may be a password.
// After these words comes a name.
const NAMED = new Set(('address address-book address-set application application-set apply-groups apply-groups-except area filter from-zone '
  + 'gateway group groups interface interface-range interfaces logical-systems neighbor policy policy-statement pool prefix-list rib route '
  + 'routing-instances rule rule-set scheduler security-zone term to-zone traffic-selector unit vlans vpn zone').split(' '));
// After these words comes another keyword.
const CONTAINERS = new Set(('applications default-policy destination destination-nat family firewall forwarding-options from functional-zone '
  + 'global host-inbound-traffic ike inet inet6 ipsec match mpls nat policies protocols routing-options schedulers security services source '
  + 'source-nat static static-nat system then to zones').split(' '));

/**
 * A statement's path as far as it is known, the first word that is not, and "…" for the rest. A first word that is
 * not known may be a secret on a line of its own, so it is not shown.
 */
function shown(tokens) {
  if (!TOP_IGNORED.has(tokens[0]) && !TOP_READ.has(tokens[0])) return 'a top-level statement that is not known';
  let end = 0;
  while (end < tokens.length) {
    const word = tokens[end];
    // Junos keywords are lower case with hyphens. Anything else standing here is somebody's value.
    if (!/^[a-z][a-z0-9.-]*$/.test(word)) break;
    end++;
    if (NAMED.has(word)) end++;
    else if (!CONTAINERS.has(word)) break;
  }
  return `${tokens.slice(0, end).join(' ')}${end < tokens.length ? ' …' : ''}`;
}

/** Turn [ a b ] groups into one statement per member. */
function expandLists(words) {
  const open = words.indexOf('[');
  if (open < 0) return words.includes(']') ? null : [words];
  const close = words.indexOf(']', open);
  if (close <= open + 1 || words.slice(open + 1, close).includes('[')) return null;
  const tails = expandLists(words.slice(close + 1));
  if (!tails) return null;
  return words.slice(open + 1, close).flatMap((member) => tails.map((tail) => [...words.slice(0, open), member, ...tail]));
}

const unquote = (word) => (word.startsWith('"') ? word.slice(1, -1).replace(/\\(.)/g, '$1') : word);

function setStatements(lines) {
  const sets = [];
  const deactivated = [];
  const bad = [];
  const odd = (text) => (text.replace(/\\./g, '').split('"').length - 1) % 2 === 1;
  for (let index = 0; index < lines.length; index++) {
    const line = index + 1;
    let text = lines[index].replace(PROMPT, '').trim();
    if (/^(set|deactivate)\s/.test(text) && odd(text)) {
      let last = index + 1;
      while (last < lines.length && !odd(lines[last])) last++;
      if (last < lines.length) {
        text = [text, ...lines.slice(index + 1, last + 1)].join('\n');
        index = last;
      }
    }
    if (NOISE.test(text) || text.startsWith('#')) continue;
    const words = text.match(/"(?:[^"\\]|\\.)*"|<[^<>\s;{}"]*>|\[|\]|[^\s[\]"]+|"/g) ?? [];
    const verb = words.shift();
    if (EDIT_VERBS.has(verb)) throw new ReaderError(`Line ${line} is a "${verb}" command. Paste the output of "show configuration", not the commands that change it.`);
    const expanded = words.includes('"') ? null : expandLists(words);
    if ((verb !== 'set' && verb !== 'deactivate') || !expanded || !words.length) {
      bad.push({ line, text });
      continue;
    }
    for (const tokens of expanded) {
      (verb === 'set' ? sets : deactivated).push({ tokens: tokens.map(unquote), line, text });
    }
  }
  const used = new Set();
  const live = sets.filter(({ tokens }) => {
    const hits = deactivated.filter((off) => off.tokens.every((word, i) => tokens[i] === word));
    for (const hit of hits) used.add(hit);
    return !hits.length;
  });
  // A deactivate that removes nothing means we did not understand what it switches off.
  const unmatched = deactivated.filter((off) => !used.has(off));
  return { statements: live, unmatched, bad };
}

function curlyStatements(lines) {
  const source = lines.map((raw) => {
    const text = raw.replace(PROMPT, '');
    return NOISE.test(text) ? '' : text;
  }).join('\n');
  const lexer = /\/\*[\s\S]*?\*\/|#[^\n]*|"(?:[^"\\]|\\.)*"|<[^<>\s;{}"]*>|[{}[\];]|\n|[^\s{}[\];"]+|"/g;
  const statements = [];
  const bad = [];
  const stack = [];
  let words = [];
  let startLine = 0;
  let line = 1;
  const report = (at) => bad.push({ line: at, text: (lines[at - 1] ?? '').trim() });
  const emit = (path, at) => {
    const off = path.some((frame) => frame.off);
    if (off) return;
    const expanded = expandLists(path.flatMap((frame) => frame.words));
    if (!expanded) return report(at);
    for (const tokens of expanded) statements.push({ tokens: tokens.map(unquote), line: at, text: (lines[at - 1] ?? '').trim() });
  };
  const frameOf = () => {
    let off = false;
    while (['inactive:', 'protect:', 'replace:'].includes(words[0])) off = words.shift() === 'inactive:' || off;
    const frame = { words, off, line: startLine, used: false };
    words = [];
    return frame;
  };
  for (const [token] of source.matchAll(lexer)) {
    if (token === '\n') {
      line++;
    } else if (token.startsWith('/*')) {
      line += token.split('\n').length - 1;
    } else if (token.startsWith('#')) {
      continue;
    } else if (token === '{') {
      if (!words.length) report(line);
      if (stack.length) stack[stack.length - 1].used = true;
      stack.push(frameOf());
    } else if (token === ';') {
      if (!words.length) continue;
      if (stack.length) stack[stack.length - 1].used = true;
      const leaf = frameOf();
      emit([...stack, leaf], leaf.line);
    } else if (token === '}') {
      if (words.length) report(startLine);
      words = [];
      // An empty container ("ge-0/0/0.0 { }") still states that the thing exists.
      if (!stack.length) report(line);
      else if (!stack[stack.length - 1].used) emit(stack, stack[stack.length - 1].line);
      stack.pop();
    } else {
      if (token === '"') report(line);
      if (!words.length) startLine = line;
      words.push(token);
      line += token.split('\n').length - 1;
    }
  }
  if (words.length) report(startLine);
  return { statements, unmatched: [], bad, truncated: stack.length > 0 };
}

function statementsOf(text) {
  const lines = String(text).replace(/\r/g, '').split('\n');
  const isSet = lines.some((raw) => /^\s*(set|deactivate)\s/.test(raw.replace(PROMPT, '')));
  return isSet ? setStatements(lines) : curlyStatements(lines);
}


// ---------------------------------------------------------------- collect

const words = (text) => new Set(text.split(' '));

// Top level sections with no effect on which packets are forwarded where.
const TOP_IGNORED = words('version groups system chassis snmp forwarding-options policy-options class-of-service firewall access event-options poe vlans switch-options ethernet-switching-options virtual-chassis wlan accounting-options smtp multi-chassis bridge-domains schedulers protocols');
const TOP_READ = words('security interfaces applications routing-options routing-instances services logical-systems tenants apply-groups apply-groups-except apply-macro');
const SECURITY_IGNORED = words('application-firewall application-tracking idp utm ike pki log certificates authentication-key-chains dynamic-address dynamic-application dynamic-vpn gprs intelligence intrusion-prevention ssh-known-hosts tcp-encap traceoptions user-identification advanced-anti-malware metadata-streaming forwarding-process resource-manager analysis datapath-debug macsec security-intelligence anti-virus content-security web-filtering cloud ngfw remote-access packet-capture screen');
const INTERFACE_IGNORED = words('description mtu vlan-tagging flexible-vlan-tagging native-vlan-id encapsulation gigether-options ether-options redundant-ether-options fabric-options aggregated-ether-options optics-options serial-options t1-options dsl-options cellular-options poe speed link-mode duplex auto-negotiation no-auto-negotiation per-unit-scheduler hierarchical-scheduler traps no-traps framing hold-time');
const UNIT_IGNORED = words('description vlan-id vlan-tags traps no-traps bandwidth encapsulation point-to-point multipoint accept-source-mac per-session-scheduler hold-time proxy-arp arp-resp inner-vlan-id vlan-id-list');
const FAMILY_IGNORED = words('mtu sampling no-redirects tcp-mss accounting no-neighbor-learn dad-disable nd6-stale-time dad-attempts');
const NEGOTIATED = words('dhcp dhcp-client dhcpv6-client negotiate-address');
const ROUTING_IGNORED = words('router-id autonomous-system forwarding-table graceful-restart nonstop-routing traceoptions ppm');
const ROUTE_FLAGS = words('no-readvertise readvertise retain install passive active no-resolve');
const ROUTE_VALUES = words('metric tag community color as-path');
const NAT_IGNORED = words('traceoptions address-persistent port-randomization interface pool-utilization-alarm pool-default-port-range pool-default-twin-port-range session-persistence-scan port-round-robin port-scaling-enlargement allow-overlapping-pools');
const SOURCE_POOL_IGNORED = words('port address-pooling address-persistent address-shared description');
const DYNAMIC_PROTOCOLS = words('bgp ospf ospf3 isis rip ripng');
const INSPECTION = words('idp idp-policy utm-policy ssl-proxy security-intelligence-policy advanced-anti-malware-policy application-traffic-control');
const MANAGEMENT_PORT = /^(fxp\d|em\d|me\d|fab\d)(\.|$)/;

/** Interface name with its unit; Junos reads a bare name as unit 0. */
const unitName = (name) => (name.includes('.') ? name : `${name}.0`);
/** `routing-instance default` is the main one. */
const instanceName = (name) => (name === 'master' ? 'default' : name);

const entry = (table, name, make) => {
  if (!table.has(name)) table.set(name, make());
  return table.get(name);
};

const newBook = () => ({ addresses: new Map(), sets: new Map(), attach: [] });
const newNat = () => ({ pools: new Map(), ruleSets: new Map() });

const newModel = () => ({
  name: '', timeZone: '',
  outside: [], // not understood outside any rule
  interfaces: new Map(), disabled: new Set(), zones: new Map(), books: new Map(),
  pairs: new Map(), global: new Map(), defaultAction: 'drop',
  applications: new Map(), applicationSets: new Map(), schedulers: new Map(), feeds: new Set(),
  nat: { source: newNat(), destination: newNat(), static: newNat() }, proxyArp: new Set(),
  routes: [], vpns: new Map(), scheduleLines: [], timeZoneLines: [], instanceOf: new Map(), dynamic: [], dynamicLines: [], steering: [], notCompared: new Map(),
  inet6: null, inet6Lines: [],
});

// The place is the whole statement path: in curly form the line alone does not say which rule it sits in.
const lost = (context, scope) => context.model.outside.push({
  line: context.line, text: context.unexpanded ? `${shown(context.tokens)} ${ADVICE}` : shown(context.tokens), place: context.tokens.join(' '), scope,
});
/** Something in this statement makes the firewall learn routes. */
const learns = (context, why) => {
  context.model.dynamic.push(why);
  context.model.dynamicLines.push(context.line);
};
const spoil = (context, object) => object.broken.push({ line: context.line, text: shown(context.tokens) });
const note = (context, what) => entry(context.model.notCompared, what, () => new Set()).add(context.line);

function addInterface(context, tokens) {
  const { model, line } = context;
  const [rawName, ...rest] = tokens;
  if (rawName === 'traceoptions') return;
  // inherit() has already copied a simple range to its ports.
  if (rawName === 'interface-range') return context.unexpanded ? lost(context, 'links') : undefined;
  const unit = rest[0] === 'unit' ? rest[1] : null;
  const name = unit === null ? rawName : `${rawName}.${unit}`;
  const [key, ...args] = unit === null ? rest : rest.slice(2);
  if (key === 'disable') { model.disabled.add(name); return; }
  if (unit === null) {
    if (key === 'mtu') note(context, 'interface MTU');
    if (key !== undefined && !INTERFACE_IGNORED.has(key)) lost(context, 'links');
    return;
  }
  const port = entry(model.interfaces, name, () => ({ addresses: [], families: new Set(), filters: [], dynamic: false, bridged: false, lines: [] }));
  port.lines.push(line);
  if (key === undefined) return;
  if (key === 'pppoe-options') { port.dynamic = true; learns(context, 'PPPoE'); return; }
  if (key !== 'family') {
    if (!UNIT_IGNORED.has(key)) lost(context, 'links');
    return;
  }
  const [family, option, ...values] = args;
  if (family === 'ethernet-switching' || family === 'bridge') { port.bridged = true; return; }
  if (family !== 'inet' && family !== 'inet6') {
    if (!['mpls', 'iso', 'ccc', 'tcc', 'vpls'].includes(family)) lost(context, 'links');
    return;
  }
  port.families.add(family);
  if (option === 'mtu') note(context, 'interface MTU');
  if (option === undefined || FAMILY_IGNORED.has(option)) return;
  if (option === 'targeted-broadcast') return lost(context, 'links');
  if (NEGOTIATED.has(option)) { port.dynamic = true; learns(context, 'DHCP or a negotiated address'); return; }
  if (option === 'policer') return note(context, 'QoS (policers)');
  if (option === 'rpf-check') return note(context, 'reverse-path (anti-spoofing) checks');
  if (option === 'filter') {
    const [direction, filter] = values;
    if ((direction !== 'input' && direction !== 'output' && direction !== 'input-list' && direction !== 'output-list') || filter === undefined) return lost(context, 'links');
    port.filters.push({ direction: direction.startsWith('input') ? 'input' : 'output', filter, line, text: `filter ${filter} on ${name}` });
    return;
  }
  if (option !== 'address') return lost(context, 'links');
  const prefix = parsePrefix(values[0]);
  if (!prefix || (prefix.family === 4) !== (family === 'inet')) return lost(context, 'links');
  let address = port.addresses.find((known) => known.family === prefix.family && known.value === prefix.value);
  if (!address) port.addresses.push(address = { ...prefix, primary: false });
  const [, flag, , third, virtualText] = values;
  if (flag === 'primary') address.primary = true;
  else if (flag === 'vrrp-group' || flag === 'vrrp-inet6-group') {
    if (!String(third).startsWith('virtual')) return;
    const virtual = parseIp(virtualText);
    if (!virtual) return lost(context, 'links');
    port.addresses.push({ ...virtual, length: prefix.length, primary: false, virtual: true });
  } else if (flag !== undefined && !['preferred', 'arp', 'ndp', 'broadcast', 'web-authentication', 'master-only'].includes(flag)) {
    lost(context, 'links');
  }
}

function addBook(context, book, tokens) {
  const [kind, name, ...args] = tokens;
  if (kind === 'description') return;
  if (kind === 'attach' && name === 'zone' && args.length === 1) { book.attach.push(args[0]); return; }
  if (kind === 'address' && name !== undefined) {
    const address = entry(book.addresses, name, () => ({ type: null, broken: [] }));
    const [first, second, third, fourth] = args;
    if (first === undefined || first === 'description') return;
    if (first === 'dns-name') {
      if (second === undefined || third !== undefined || address.type) return spoil(context, address);
      Object.assign(address, { type: 'fqdn', fqdn: second.toLowerCase() });
      return;
    }
    if (first === 'wildcard-address') {
      if (second === undefined || third !== undefined || address.type) return spoil(context, address);
      Object.assign(address, { type: 'wildcard', wildcard: second });
      return;
    }
    if (first === 'range-address') {
      const low = parseIp(second?.split('/')[0]);
      const high = parseIp(fourth?.split('/')[0]);
      if (!low || !high || third !== 'to' || low.family !== high.family || low.value > high.value || address.type) return spoil(context, address);
      Object.assign(address, { type: 'range', range: { family: low.family, low: low.value, high: high.value } });
      return;
    }
    const prefix = parsePrefix(first);
    if (!prefix || second !== undefined || address.type) return spoil(context, address);
    Object.assign(address, { type: 'range', range: rangeOf(prefix) });
    return;
  }
  if (kind === 'address-set' && name !== undefined) {
    const set = entry(book.sets, name, () => ({ members: [], broken: [] }));
    const [type, member, extra] = args;
    if (type === undefined || type === 'description') return;
    if ((type !== 'address' && type !== 'address-set') || member === undefined || extra !== undefined) return spoil(context, set);
    set.members.push(member);
    return;
  }
  lost(context, 'policy');
}

function addZone(context, tokens) {
  const { model, line } = context;
  const [kind, name, key, ...args] = tokens;
  if (kind === 'functional-zone') return;
  if (kind !== 'security-zone' || name === undefined) return lost(context, 'links');
  const zone = entry(model.zones, name, () => ({ interfaces: new Map(), book: newBook() }));
  if (key === undefined) return;
  if (['description', 'tcp-rst', 'application-tracking', 'source-identity-log', 'unified-access-control'].includes(key)) return;
  if (key === 'screen') return note(context, 'screens and DoS settings');
  if (key === 'host-inbound-traffic') return note(context, 'traffic to the firewall itself (host-inbound-traffic)');
  if (key === 'address-book') return addBook(context, zone.book, args);
  if (key.startsWith('advance-policy-based-routing')) { model.steering.push({ line, text: context.text }); return; }
  if (key === 'interfaces' && args[0] !== undefined) {
    const [port, sub] = args;
    if (port === 'all') return lost(context, 'links');
    entry(zone.interfaces, unitName(port), () => []).push(line);
    if (sub === 'host-inbound-traffic') note(context, 'traffic to the firewall itself (host-inbound-traffic)');
    else if (sub !== undefined) lost(context, 'links');
    return;
  }
  lost(context, 'links');
}

const MATCH_LISTS = words('source-address destination-address application from-zone to-zone dynamic-application source-identity url-category source-end-user-profile');
const EXCLUSIONS = words('source-address-excluded destination-address-excluded');

const newRule = () => ({ match: new Map(), flags: new Set(), action: null, scheduler: null, inspection: [], lines: [], texts: [], broken: [] });

/** The body of a policy, after its name. One statement may carry several criteria. */
function addPolicyBody(context, rule, tokens) {
  if (!rule.lines.includes(context.line)) rule.lines.push(context.line);
  rule.texts.push(context.tokens.join(' '));
  let at = 0;
  let section = null;
  while (at < tokens.length) {
    const word = tokens[at++];
    if (word === 'match' || word === 'then') { section = word; continue; }
    if (word === 'description' && section === null) return;
    if (word === 'scheduler-name' && at < tokens.length) { rule.scheduler = tokens[at++]; continue; }
    if (section === 'match' && EXCLUSIONS.has(word)) { rule.flags.add(word); continue; }
    if (section === 'match' && MATCH_LISTS.has(word) && at < tokens.length) {
      entry(rule.match, word, () => new Set()).add(tokens[at++]);
      continue;
    }
    if (section !== 'then') return spoil(context, rule);
    if (word === 'log') return note(context, 'logging');
    if (word === 'count') return;
    if (word !== 'permit' && word !== 'deny' && word !== 'reject') return spoil(context, rule);
    const action = word === 'permit' ? 'permit' : 'drop';
    if (rule.action && rule.action !== action) return spoil(context, rule);
    rule.action = action;
    const [option, value, extra] = tokens.slice(at);
    if (option === undefined) return;
    // What a denied session is told (profile, ssl-proxy block page) does not change that it is denied.
    if (action === 'drop') return ['application-services', 'profile', 'ssl-proxy'].includes(option) ? undefined : spoil(context, rule);
    if (option === 'application-services' && value?.startsWith('advance-policy-based-routing')) context.model.steering.push({ line: context.line, text: context.text });
    if (option === 'application-services' && INSPECTION.has(value)) { rule.inspection.push(context.line); return; }
    if (option === 'destination-address' && (value === 'drop-translated' || value === 'drop-untranslated') && extra === undefined) { rule.flags.add(value); return; }
    return spoil(context, rule);
  }
}

function addPolicy(context, tokens) {
  const { model } = context;
  const [first, ...rest] = tokens;
  if (first === 'from-zone' && rest[1] === 'to-zone' && rest[3] === 'policy' && rest[4] !== undefined) {
    const [from, , to, , name, ...body] = rest;
    if (from === 'junos-host') return note(context, 'traffic from the firewall itself (junos-host policies)');
    if (to === 'junos-host') return note(context, 'traffic to the firewall itself (junos-host policies)');
    if (from === 'any' || to === 'any') return lost(context, 'policy');
    const pair = entry(model.pairs, `${from} ${to}`, () => ({ from, to, rules: new Map() }));
    return addPolicyBody(context, entry(pair.rules, name, newRule), body);
  }
  if (first === 'global' && rest[0] === 'policy' && rest[1] !== undefined) return addPolicyBody(context, entry(model.global, rest[1], newRule), rest.slice(2));
  if (first === 'default-policy' && (rest[0] === 'permit-all' || rest[0] === 'deny-all') && rest.length === 1) {
    model.defaultAction = rest[0] === 'permit-all' ? 'permit' : 'drop';
    return;
  }
  // Streaming what a zone pair's sessions look like to a service is inspection: it decides nothing here.
  if (first === 'from-zone' && rest[1] === 'to-zone' && rest[3] === 'application-services' && rest[4] === 'security-metadata-streaming-policy' && rest.length === 6) {
    return note(context, `inspection: metadata streaming from ${rest[0]} to ${rest[2]}`);
  }
  if (['policy-rematch', 'stats', 'traceoptions', 'pre-id-default-policy'].includes(first)) return;
  lost(context, 'policy');
}

function addApplicationFields(context, app, fields, tokens) {
  for (let at = 0; at < tokens.length; at += 2) {
    const [key, value] = [tokens[at], tokens[at + 1]];
    if (value === undefined) return spoil(context, app);
    // A gateway for one protocol lets further connections in; which ones is not compared.
    if (key === 'application-protocol' || key === 'alg') note(context, 'ALG settings');
    if (['description', 'inactivity-timeout', 'application-protocol', 'alg'].includes(key)) continue;
    if (key === 'protocol') {
      const number = protocolNumber(value);
      // Junos writes its own "any" application as protocol 0, so 0 in a custom one is not taken literally.
      if (!number || (fields.protocol ?? number) !== number) return spoil(context, app);
      fields.protocol = number;
    } else if (key === 'destination-port' || key === 'source-port') {
      const whole = portNumber(value);
      const [low, high = low] = whole === null && value.split('-').length === 2 ? value.split('-').map(portNumber) : [whole];
      const field = key === 'source-port' ? 'sourcePorts' : 'destinationPorts';
      if (low === null || high === null || low > high || fields[field]) return spoil(context, app);
      fields[field] = [low, high];
    } else if (key === 'icmp-type' || key === 'icmp6-type') {
      const named = { 'echo-request': key === 'icmp-type' ? 8 : 128, 'echo-reply': key === 'icmp-type' ? 0 : 129 };
      const type = Object.hasOwn(named, value) ? named[value] : /^\d+$/.test(value) ? Number(value) : null;
      if (type === null) return spoil(context, app);
      fields.type = type;
      fields.typeProtocol = key === 'icmp-type' ? 1 : 58;
    } else if (key === 'icmp-code' || key === 'icmp6-code') {
      if (!/^\d+$/.test(value)) return spoil(context, app);
      fields.code = Number(value);
    } else {
      return spoil(context, app);
    }
  }
}

function addApplication(context, tokens) {
  const { model } = context;
  const [kind, name, ...rest] = tokens;
  if (kind === 'application' && name !== undefined) {
    const app = entry(model.applications, name, () => ({ terms: new Map(), broken: [] }));
    if (rest[0] === 'description' || !rest.length) return;
    const inTerm = rest[0] === 'term';
    if (inTerm && rest[1] === undefined) return spoil(context, app);
    const fields = entry(app.terms, inTerm ? `term ${rest[1]}` : '', () => ({}));
    return addApplicationFields(context, app, fields, inTerm ? rest.slice(2) : rest);
  }
  if (kind === 'application-set' && name !== undefined) {
    const set = entry(model.applicationSets, name, () => ({ members: [], broken: [] }));
    const [type, member, extra] = rest;
    if (type === undefined || type === 'description') return;
    if ((type !== 'application' && type !== 'application-set') || member === undefined || extra !== undefined) return spoil(context, set);
    set.members.push(member);
    return;
  }
  lost(context, 'policy');
}

/** "N" or "N to M" starting at tokens[at]; returns [range, next] or null. */
function portRange(tokens, at) {
  const low = portNumber(tokens[at]);
  if (tokens[at + 1] !== 'to') return low === null ? null : [[low, low], at + 1];
  const high = portNumber(tokens[at + 2]);
  return low === null || high === null || low > high ? null : [[low, high], at + 3];
}

const NAT_CRITERIA = words('source-address source-address-name destination-address destination-address-name destination-port source-port protocol application');

function addNatMatch(context, kind, rule, tokens) {
  let at = 0;
  while (at < tokens.length) {
    const key = tokens[at++];
    // Junos static NAT matches addresses and ports only.
    if (!NAT_CRITERIA.has(key) || (kind === 'static' && (key === 'protocol' || key === 'application')) || at >= tokens.length) return spoil(context, rule);
    const list = entry(rule.match, key, () => []);
    if (key === 'destination-port' || key === 'source-port') {
      const range = portRange(tokens, at);
      if (!range) return spoil(context, rule);
      list.push(range[0]);
      at = range[1];
      continue;
    }
    const raw = tokens[at++];
    const value = key === 'protocol' ? protocolNumber(raw) : key.endsWith('-address') ? parsePrefix(raw) : raw;
    if (value === null) return spoil(context, rule);
    list.push(value);
  }
}

function addNatThen(context, kind, rule, tokens) {
  const { then } = rule;
  const [action, what, value, ...more] = tokens;
  const set = (type) => {
    if (then.type && then.type !== type) return spoil(context, rule);
    then.type = type;
  };
  if (action !== `${kind}-nat`) return spoil(context, rule);
  if (what === undefined) return;
  if (kind !== 'static') {
    if (what === 'off') {
      if (value !== undefined) spoil(context, rule);
      return set('off');
    }
    if (tokens.includes('any-remote-host')) note(context, 'sessions that persistent NAT lets in from outside');
    // persistent-nat only adds state for later sessions; the policy still decides them.
    const extra = value === 'persistent-nat' ? value : more[0];
    if (kind === 'source' && what === 'interface') {
      if (value !== undefined && value !== 'persistent-nat') spoil(context, rule);
      return set('interface');
    }
    if (what !== 'pool' || value === undefined || (then.pool && then.pool !== value)) return spoil(context, rule);
    if (extra !== undefined && extra !== 'persistent-nat') spoil(context, rule);
    then.pool = value;
    return set('pool');
  }
  if (what !== 'prefix' && what !== 'prefix-name') return spoil(context, rule);
  set(what);
  const args = tokens.slice(2);
  let at = 0;
  while (at < args.length) {
    const word = args[at++];
    if (word === 'mapped-port') {
      const range = portRange(args, at);
      if (!range) return spoil(context, rule);
      then.mappedPort = range[0];
      at = range[1];
    } else if (what === 'prefix-name' && !then.name) then.name = word;
    else if (what === 'prefix' && !then.prefix && parsePrefix(word)) then.prefix = parsePrefix(word);
    else spoil(context, rule);
  }
}

function addNatPool(context, kind, pool, tokens) {
  const [key, ...args] = tokens;
  if (key === undefined || key === 'description') return;
  if (key !== 'address') {
    if (!(kind === 'source' && SOURCE_POOL_IGNORED.has(key))) spoil(context, pool);
    return;
  }
  const [first, second, ...rest] = args;
  if (first === 'port' && kind === 'destination') {
    const port = portNumber(second);
    if (port === null || rest.length) return spoil(context, pool);
    pool.port = port;
    return;
  }
  const low = parsePrefix(first);
  if (!low) return spoil(context, pool);
  if (second === 'to') {
    const high = parsePrefix(rest[rest[0] === 'address' ? 1 : 0]);
    if (!high || high.family !== low.family || high.value < low.value) return spoil(context, pool);
    pool.ranges.push({ family: low.family, low: low.value, high: high.value });
    return;
  }
  pool.ranges.push(rangeOf(low));
  if (second === undefined) return;
  if (second !== 'port' || kind !== 'destination' || rest.length !== 1 || portNumber(rest[0]) === null) return spoil(context, pool);
  pool.port = portNumber(rest[0]);
}

function addNat(context, tokens) {
  const { model, line } = context;
  const [kind, section, name, ...rest] = tokens;
  if (kind === 'proxy-arp') {
    // proxy-arp interface X address A [to B]
    const at = tokens.indexOf('address');
    const prefix = parsePrefix(tokens[at + 1]);
    if (at > 0 && prefix) model.proxyArp.add(formatIp(prefix));
    return;
  }
  if (kind === 'proxy-ndp') return note(context, 'proxy NDP');
  if (NAT_IGNORED.has(kind)) return;
  if (!Object.hasOwn(model.nat, kind)) return lost(context, 'nat');
  if (NAT_IGNORED.has(section)) return;
  if (section === 'pool' && name !== undefined) return addNatPool(context, kind, entry(model.nat[kind].pools, name, () => ({ ranges: [], port: null, broken: [] })), rest);
  if (section !== 'rule-set' || name === undefined) return lost(context, 'nat');
  const ruleSet = entry(model.nat[kind].ruleSets, name, () => ({ name, from: [], to: [], rules: new Map(), texts: [] }));
  const [key, ...args] = rest;
  if (key === 'description' || key === undefined) return;
  if (key === 'from' || key === 'to') {
    const [type, value, extra] = args;
    if (!['interface', 'zone', 'routing-instance'].includes(type) || value === undefined || (key === 'to' && kind !== 'source')) return lost(context, 'nat');
    if (extra !== undefined) lost(context, 'nat');
    ruleSet[key].push({ type, name: type === 'interface' ? unitName(value) : value, line });
    ruleSet.texts.push(context.tokens.join(' '));
    return;
  }
  if (key !== 'rule' || args[0] === undefined) return lost(context, 'nat');
  const rule = entry(ruleSet.rules, args[0], () => ({ match: new Map(), then: {}, lines: [], texts: [], broken: [] }));
  if (!rule.lines.includes(line)) rule.lines.push(line);
  rule.texts.push(context.tokens.join(' '));
  const [part, ...body] = args.slice(1);
  if (part === undefined || part === 'description') return;
  if (part === 'match') return addNatMatch(context, kind, rule, body);
  if (part === 'then') return addNatThen(context, kind, rule, body);
  spoil(context, rule);
}

function addSecurity(context, tokens) {
  const { model, line } = context;
  const [section, ...rest] = tokens;
  if (section === 'zones') return rest.length ? addZone(context, rest) : undefined;
  if (section === 'policies') return rest.length ? addPolicy(context, rest) : undefined;
  if (section === 'nat') return rest.length ? addNat(context, rest) : undefined;
  if (section === 'address-book') return rest.length ? addBook(context, entry(model.books, rest[0], newBook), rest.slice(1)) : undefined;
  if (section === 'forwarding-options') {
    const [family, name, mode, value, extra] = rest;
    if (family !== 'family' || mode !== 'mode' || extra !== undefined) return lost(context, 'policy');
    if (name === 'inet6' && !['flow-based', 'drop', 'packet-based'].includes(value)) return lost(context, 'policy');
    if (name === 'inet6') { model.inet6 = value; model.inet6Lines.push(line); return; }
    if (value === 'packet-based') throw new ReaderError(`Line ${line} puts this device in packet mode, where there are no zones or policies. samewall reads flow mode only.`);
    if (name !== 'iso' && value !== 'flow-based') lost(context, 'policy');
    return;
  }
  if (section === 'ipsec') return addIpsec(context, rest);
  // Every part of APBR but the profile and tracing decides where matched traffic goes.
  if (section === 'advance-policy-based-routing') {
    if (rest[0] !== 'profile' && rest[0] !== 'traceoptions') model.steering.push({ line, text: context.text });
    return;
  }
  if (section === 'flow' && rest.some((word) => word.startsWith('drop-matching-'))) return lost(context, 'policy');
  if (section === 'flow') {
    // Only session timeouts are known to leave packets alone (CLI reference, "aging" and "tcp-session").
    if (rest[0] === 'aging' || (rest[0] === 'tcp-session' && (rest[1] === 'tcp-initial-timeout' || rest[1] === 'time-wait-state'))) return;
    return note(context, 'flow settings, such as SYN checks and unrequested DNS replies');
  }
  if (section === 'alg') return note(context, 'ALG settings');
  if (section === 'screen') return note(context, 'screens and DoS settings');
  if (section === 'log') return note(context, 'logging');
  if (section === 'dynamic-address' && rest[0] === 'address-name') model.feeds.add(rest[1]);
  if (!SECURITY_IGNORED.has(section)) lost(context, 'policy');
}

function addIpsec(context, tokens) {
  const { model, line } = context;
  const [kind, name, key, value, option, prefixText] = tokens;
  if (kind !== 'vpn' || name === undefined) return;
  const vpn = entry(model.vpns, name, () => ({ bind: null, remotes: [] }));
  if (key === 'bind-interface' && value !== undefined) vpn.bind = unitName(value);
  if (key !== 'traffic-selector') return;
  note(context, 'which traffic an IPsec tunnel encrypts (traffic selectors)');
  if (option === 'remote-ip') vpn.remotes.push({ prefix: parsePrefix(prefixText), line, text: shown(context.tokens), place: context.tokens.join(' ') });
}

/** A forwarding table filter acts on all traffic: it can drop it or send it elsewhere. */
function addForwardingOptions(context, tokens) {
  if (tokens[0] !== 'family' || tokens[2] !== 'filter') return;
  lost(context, 'policy');
  context.model.steering.push({ line: context.line, text: context.text });
}

function addRoute(context, instance, family, tokens) {
  const { model, line } = context;
  const [destination, ...rest] = tokens;
  const prefix = parsePrefix(destination);
  if (!prefix || (prefix.family === 4) !== (family === 'inet')) return lost(context, 'routes');
  let target = model.routes.find((known) => known.instance === instance && known.prefix.family === prefix.family && known.prefix.value === prefix.value && known.prefix.length === prefix.length);
  if (!target) model.routes.push(target = { instance, prefix, preference: 5, hops: new Map(), drop: false, lines: [], said: [] });
  target.lines.push(line);
  target.said.push(context.tokens.join(' '));
  const hop = (name) => entry(target.hops, name, () => ({ preference: null, via: null }));
  let at = 0;
  // An option that is not known is reported; what else the statement says is still read.
  let known = true;
  while (at < rest.length) {
    const key = rest[at++];
    if (ROUTE_FLAGS.has(key)) continue;
    if (ROUTE_VALUES.has(key) && at < rest.length) at++;
    else if (key === 'discard' || key === 'reject') target.drop = true;
    else if (key === 'preference' && /^\d+$/.test(rest[at])) target.preference = Number(rest[at++]);
    else if (key === 'next-hop' && at < rest.length) hop(rest[at++]);
    else if (key === 'qualified-next-hop' && at < rest.length) {
      const qualified = hop(rest[at++]);
      while (at < rest.length) {
        const [option, value] = [rest[at++], rest[at++]];
        if (option === 'preference' && /^\d+$/.test(value)) qualified.preference = Number(value);
        else if (option === 'interface' && value !== undefined) qualified.via = unitName(value);
        else if (option !== 'metric') known = false;
      }
    } else known = false;
  }
  if (!known) lost(context, 'routes');
}

function addRouting(context, instance, tokens) {
  const [first, ...rest] = tokens;
  if (first === undefined || ROUTING_IGNORED.has(first)) return;
  if (first === 'static') {
    if (rest[0] === 'route') return addRoute(context, instance, 'inet', rest.slice(1));
    return rest.length ? lost(context, 'routes') : undefined;
  }
  if (first === 'rib') {
    const [ribName, section, route, ...body] = rest;
    const named = /^(?:(.+)\.)?(inet6?)\.0$/.exec(ribName ?? '');
    if (named && section === 'static' && route === 'route') return addRoute(context, named[1] ?? instance, named[2], body);
  }
  if (first === 'interface-routes' || first === 'rib-groups' || first === 'instance-import') {
    learns(context, 'routes shared between routing tables');
    return;
  }
  lost(context, 'routes');
}

function addProtocols(context, tokens) {
  // Label-switched paths reach the main table only with these.
  if (tokens[0] === 'mpls' && (tokens.includes('install') || tokens.includes('traffic-engineering'))) return lost(context, 'routes');
  if (!DYNAMIC_PROTOCOLS.has(tokens[0])) return;
  learns(context, tokens[0].toUpperCase());
  note(context, 'routes learned by a protocol');
}

function addInstance(context, tokens) {
  const { model } = context;
  const [name, key, ...rest] = tokens;
  if (name === undefined || key === undefined) return;
  if (key === 'interface' && rest[0] !== undefined) { model.instanceOf.set(unitName(rest[0]), name); return; }
  if (key === 'routing-options') return addRouting(context, name, rest);
  if (key === 'forwarding-options') return addForwardingOptions(context, rest);
  if (key === 'protocols') return addProtocols(context, rest);
  if (key === 'vrf-target' || key === 'vrf-import') { learns(context, 'VRF route import'); return; }
  if (key === 'instance-type') {
    if (!['virtual-router', 'vrf', 'forwarding', 'no-forwarding'].includes(rest[0])) lost(context, 'routes');
    return;
  }
  if (!['description', 'route-distinguisher', 'vrf-export', 'vrf-table-label'].includes(key)) lost(context, 'routes');
}

/** Keywords after which the next word is somebody's name, so `apply-groups` there is not a directive. */
const NAMES_FOLLOW = words('address address-set application application-set policy rule rule-set pool term security-zone address-book description scheduler-name zone from-zone to-zone source-address destination-address');

const directive = (tokens, keyword) => tokens.some((word, i) => word === keyword && i < tokens.length - 1 && i >= tokens.length - 2 && !NAMES_FOLLOW.has(tokens[i - 1]));

/** A group made only of these cannot change what is forwarded. */
const harmlessGroup = (groups, name) => {
  const inside = groups.filter((each) => each.tokens[1] === name);
  return inside.length > 0 && inside.every(({ tokens }) => ['system', 'snmp', 'chassis'].includes(tokens[2])
    || (tokens[2] === 'interfaces' && MANAGEMENT_PORT.test(tokens[3] ?? '')));
};

/** Statements that carry routes from one routing table to another. */
const LEAKS = words('next-table rib-group rib-groups instance-import instance-export import-rib');

function addStatement(context, tokens) {
  const { model, line } = context;
  const [top, ...rest] = tokens;
  if (top === 'groups') return;
  if (['routing-options', 'routing-instances', 'protocols'].includes(top) && tokens.some((word) => LEAKS.has(word))) lost(context, 'routes');
  // inherit() has already applied the group.
  if (isDirective(tokens)) return context.unexpanded ? lost(context, 'policy') : undefined;
  if (tokens.includes('apply-macro')) return;
  if (top === 'security') return addSecurity(context, rest);
  if (top === 'interfaces') return rest.length ? addInterface(context, rest) : undefined;
  if (top === 'applications') return rest.length ? addApplication(context, rest) : undefined;
  if (top === 'routing-options') return addRouting(context, 'default', rest);
  if (top === 'routing-instances') return addInstance(context, rest);
  if (top === 'protocols') addProtocols(context, rest);
  if (top === 'forwarding-options') return addForwardingOptions(context, rest);
  // Both can rewrite the config while the firewall runs.
  if (top === 'event-options' && (rest.includes('change-configuration') || rest.includes('event-script'))) return lost(context, 'policy');
  if (top === 'system' && rest[0] === 'host-name') model.name = rest[1] ?? '';
  if (top === 'system' && rest[0] === 'time-zone') { model.timeZone = rest[1] ?? ''; model.timeZoneLines.push(line); }
  if (top === 'chassis' && rest[0] === 'cluster') note(context, 'HA state');
  if (top === 'class-of-service') note(context, 'QoS');
  if (top === 'schedulers' && rest[0] === 'scheduler' && rest[1] !== undefined) {
    entry(model.schedulers, rest[1], () => []).push(rest.slice(2).join(' '));
    model.scheduleLines.push(line);
  }
  if (top === 'services') {
    if (rest[0] === 'ip-monitoring') lost(context, 'routes');
    if (rest[0] === 'web-proxy') lost(context, 'policy');
    return;
  }
  if (!TOP_IGNORED.has(top)) lost(context, 'policy');
}

// ---------------------------------------------------------------- schedules

const DAYS = ['friday', 'monday', 'saturday', 'sunday', 'thursday', 'tuesday', 'wednesday'];
const TIME = '((?:[01]?\\d|2[0-3]):[0-5]\\d)(?::00)?';
const TIMES = new RegExp(`^start-time ${TIME} stop-time ${TIME}$`);
const DATES = new RegExp(`^start-date (\\d{4})-(\\d\\d)-(\\d\\d)\\.${TIME} stop-date (\\d{4})-(\\d\\d)-(\\d\\d)\\.${TIME}$`);
const clock = (text) => text.padStart(5, '0');

/**
 * A scheduler in the form every reader writes: `daily=09:00-17:00`, `weekly friday=...;monday=...` or `once=from-to`.
 * '' when it covers every minute of the week, null when it does not fit that form.
 */
function scheduleForm(body) {
  const days = new Map();
  const once = [];
  for (const line of body) {
    const date = DATES.exec(line);
    if (date) {
      const [, year, month, day, from, endYear, endMonth, endDay, to] = date;
      once.push(`${year}/${month}/${day}@${clock(from)}-${endYear}/${endMonth}/${endDay}@${clock(to)}`);
      continue;
    }
    const [day, ...rest] = line.split(' ');
    if (day !== 'daily' && !DAYS.includes(day)) return null;
    const value = rest.join(' ');
    const times = TIMES.exec(value);
    const window = value === 'all-day' ? '00:00-24:00' : value === 'exclude' ? 'exclude' : times && clock(times[1]) < clock(times[2]) ? `${clock(times[1])}-${clock(times[2])}` : null;
    if (!window) return null;
    entry(days, day, () => new Set()).add(window);
  }
  // How a date window combines with weekly times has no common form.
  if (once.length) return days.size ? null : `once=${once.sort().join(',')}`;
  // A named day replaces what `daily` says for it.
  const week = [];
  for (const day of DAYS) {
    const windows = [...(days.get(day) ?? days.get('daily') ?? [])].sort();
    if (windows.includes('exclude')) { if (windows.length > 1) return null; continue; }
    if (windows.length) week.push([day, windows.join(',')]);
  }
  if (!week.length) return null;
  const [, first] = week[0];
  if (week.length < DAYS.length || week.some(([, windows]) => windows !== first)) return `weekly ${week.map(([day, windows]) => `${day}=${windows}`).join(';')}`;
  return first === '00:00-24:00' ? '' : `daily=${first}`;
}

function scheduleCondition(state, name, body, lines) {
  const form = scheduleForm(body);
  if (form === '') return null;
  // Clocks and time zones may differ between two firewalls, so sharing across vendors is an assumption.
  if (form !== null) return condition(`schedule:${form}`, `schedule ${name}`, lines, { assumption: true, ...(!form.startsWith('once=') && REAL) });
  return condition(`srx:schedule:${state.model.timeZone} ${[...body].sort().join('; ')}`, `schedule ${name}`, lines);
}

// ---------------------------------------------------------------- inheritance

/** Choices of which a statement holds one. */
const EXCLUSIVE = [words('permit deny reject'), words('next-hop discard reject next-table qualified-next-hop receive'),
  words('off pool interface prefix prefix-name nptv6-prefix inet'), words('permit-all deny-all')];

/** True when the token at `at` stands where one of several choices goes. */
const choiceAt = (tokens, at) => ['then', 'source-nat', 'destination-nat', 'static-nat', 'default-policy'].includes(tokens[at - 1]) || tokens[at - 2] === 'route';

const ADVICE = '-- export with "show configuration | display inheritance | no-more"';

const prefixKey = (tokens, length) => tokens.slice(0, length).join('\u0000');

/** What the config holds: for every path, which words follow it and who put them there. */
function newTree() {
  const next = new Map();
  const whole = new Set();
  return {
    next,
    has: (tokens) => whole.has(prefixKey(tokens, tokens.length)),
    add(tokens, origin) {
      whole.add(prefixKey(tokens, tokens.length));
      tokens.forEach((word, i) => entry(entry(next, prefixKey(tokens, i), () => new Map()), word, () => new Set()).add(origin));
    },
    /** The words after a path that someone other than `origin` put there. */
    others(tokens, length, origin) {
      return [...(next.get(prefixKey(tokens, length)) ?? [])].filter(([, origins]) => origins.size > 1 || !origins.has(origin)).map(([word]) => word);
    },
  };
}

/** True when the last token names one entry of a list, so that an entry from a group stands beside the others. */
function isListEntry(tokens) {
  const [a, b, c, d] = tokens;
  const [before3, before2, before] = tokens.slice(-4);
  if (['address', 'address-set', 'application', 'application-set'].includes(before) && ['address-set', 'application-set'].includes(before3)) return true;
  if (before === 'qualified-next-hop') return true;
  if (a === 'interfaces') return before === 'address' && (before2 === 'inet' || before2 === 'inet6');
  if (a === 'routing-instances') return tokens.length === 4 && c === 'interface';
  if (a === 'policy-options') return tokens.length === 4 && b === 'prefix-list';
  if (a !== 'security') return false;
  if (b === 'nat') return c === 'source' && d === 'pool' && before === 'address';
  if (b !== 'zones') return false;
  if (before === 'interfaces') return before3 === 'security-zone';
  return (before === 'system-services' || before === 'protocols') && before2 === 'host-inbound-traffic';
}

/** Whether adding an inherited statement is certain to mean what Junos means by it. */
function certain(tree, tokens, origin) {
  const last = tokens.length - 1;
  // The place a statement's own value goes must be empty, except where each word is a thing of its own.
  const flag = tokens[last] === 'count' || tokens[last - 1] === 'log';
  if (!isListEntry(tokens) && !flag && tree.others(tokens, last, origin).some((word) => word !== tokens[last])) return false;
  if (tokens.some((word, at) => choiceAt(tokens, at) && EXCLUSIVE.some((choices) => choices.has(word)
    && tree.others(tokens, at, origin).some((other) => other !== word && choices.has(other))))) return false;
  // An address has one value, however it is written.
  const address = tokens.includes('address-book') ? tokens.indexOf('address', tokens.indexOf('address-book') + 1) : -1;
  if (address >= 0 && tree.others(tokens, address + 2, origin).length) return false;
  // A group's primary address must not take the place of one the config itself marks.
  if (tokens[0] === 'interfaces' && tokens[last] === 'primary'
    && [...(tree.next.get(prefixKey(tokens, last - 1))?.keys() ?? [])].some((address) => tree.others([...tokens.slice(0, last - 1), address], last, origin).includes('primary'))) return false;
  // Where a new term would go among the terms already there is not known.
  const term = tokens.indexOf('term');
  if ((tokens[0] === 'firewall' || tokens[0] === 'policy-options') && term >= 0
    && !tree.next.has(prefixKey(tokens, term + 2)) && tree.others(tokens, term + 1, origin).length) return false;
  // Where a new policy or NAT rule would go in the order is not known.
  if (tokens[0] !== 'security' || (tokens[1] !== 'policies' && tokens[1] !== 'nat')) return true;
  const rule = tokens.indexOf(tokens[1] === 'nat' ? 'rule' : 'policy', 2);
  return rule < 0 || tree.next.has(prefixKey(tokens, rule + 2));
}

/** A name pattern such as `<*>` or `<ge-*>` as a regular expression, or null when it is more than * and ?. */
function patternOf(word) {
  const inner = word.slice(1, -1);
  if (/[[\]{}]/.test(inner)) return null;
  return new RegExp(`^${inner.replace(/[.+^$()|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`);
}

const isPattern = (word) => word.startsWith('<') && word.endsWith('>');

/** Where a group's statement lands when the group is applied at `path`: none, one or several places; null if not certain. */
function landing(tree, path, body) {
  if (body.length <= path.length) return [];
  let places = [[]];
  for (const [i, word] of body.entries()) {
    const pattern = isPattern(word) ? patternOf(word) : undefined;
    if (pattern === null) return null;
    if (i < path.length) {
      if (pattern ? !pattern.test(path[i]) : word !== path[i]) return [];
      places = places.map((place) => [...place, path[i]]);
      continue;
    }
    // A pattern beyond the apply point only fills in what is there; it creates nothing.
    places = places.flatMap((place) => (pattern
      ? [...(tree.next.get(prefixKey(place, place.length))?.keys() ?? [])].filter((name) => pattern.test(name)).map((name) => [...place, name])
      : [[...place, word]]));
  }
  return places;
}

const isDirective = (tokens) => directive(tokens, 'apply-groups') || directive(tokens, 'apply-groups-except');

const MAX_POINTS = 1000;

/** The ports of a simple interface-range, or null. */
function rangeMembers(statements) {
  const members = [];
  for (const { tokens } of statements) {
    const [, , , key, first, to, last, extra] = tokens;
    if (key === 'member' && first !== undefined && to === undefined && !/[[\]*?<>]/.test(first)) members.push(first);
    else if (key === 'member-range') {
      const from = /^(\D+-\d+\/\d+\/)(\d+)$/.exec(first ?? '');
      const upTo = /^(\D+-\d+\/\d+\/)(\d+)$/.exec(last ?? '');
      if (to !== 'to' || extra !== undefined || !from || !upTo || from[1] !== upTo[1] || Number(upTo[2]) < Number(from[2]) || upTo[2] - from[2] > 200) return null;
      for (let port = Number(from[2]); port <= Number(upTo[2]); port++) members.push(`${from[1]}${port}`);
    } else if (key === 'member') return null;
  }
  return members;
}

const ATTRIBUTES = new Set([...MATCH_LISTS, ...words('source-address-name destination-address-name source-port destination-port protocol')]);

/** A hand-written `match a x b y` as one statement for each attribute, so that each is weighed on its own. */
function oneAttributeEach(statement) {
  const { tokens } = statement;
  const at = tokens.indexOf('match');
  const inRule = tokens.includes('security') && (tokens[at - 2] === 'policy' || tokens[at - 2] === 'rule');
  if (at < 0 || !inRule) return [statement];
  const head = tokens.slice(0, at + 1);
  const parts = [];
  let next = at + 1;
  while (next < tokens.length) {
    const width = EXCLUSIONS.has(tokens[next]) ? 1 : !ATTRIBUTES.has(tokens[next]) ? 0 : tokens[next + 2] === 'to' ? 4 : 2;
    if (!width || next + width > tokens.length) break;
    parts.push([...head, ...tokens.slice(next, next + width)]);
    next += width;
  }
  if (!parts.length) return [statement];
  if (next < tokens.length) parts.push([...(tokens[next] === 'then' ? tokens.slice(0, at) : head), ...tokens.slice(next)]);
  return parts.map((part) => ({ ...statement, tokens: part }));
}

/**
 * Add what apply-groups and interface-range put into the config, where that is certain. What the config says
 * itself always stays. A statement that could not be applied in full is marked `unexpanded`.
 */
function inherit(statements) {
  const groups = new Map();
  const ranges = new Map();
  const except = [];
  const points = [];
  const tree = newTree();
  const own = statements.filter((each) => each.tokens[0] !== 'groups');
  for (const each of statements) if (each.tokens[0] === 'groups') entry(groups, each.tokens[1], () => []).push(each);
  const note = (tokens, source) => {
    const at = tokens.length - 2;
    if (tokens[at] === 'apply-groups-except') except.push({ path: tokens.slice(0, at), group: tokens.at(-1) });
    else points.push({ path: tokens.slice(0, at), group: tokens.at(-1), source });
  };
  for (const each of own) {
    if (isDirective(each.tokens)) note(each.tokens, each);
    else tree.add(each.tokens, '');
    if (each.tokens[0] === 'interfaces' && each.tokens[1] === 'interface-range' && each.tokens[2] !== undefined) entry(ranges, each.tokens[2], () => []).push(each);
  }

  const added = [];
  const failed = new Set();
  const pointKey = ({ path, group, via = [] }) => [...path, '', group, '', ...via].join(' ');
  const seen = new Set(points.map(pointKey));
  const harmless = [...groups.values()].flat();
  const add = (tokens, origin, from) => {
    if (tree.has(tokens)) return false;
    if (!certain(tree, tokens, origin)) { failed.add(from.source); return false; }
    tree.add(tokens, origin);
    const statement = { tokens, line: from.line, text: from.text };
    added.push(statement);
    if (tokens[0] === 'interfaces' && tokens[1] === 'interface-range') entry(ranges, tokens[2], () => []).push(statement);
    return true;
  };

  // Groups can apply groups and fill interface ranges, so go round until nothing new turns up.
  for (let changed = true; changed;) {
    changed = false;
    // What is applied deeper down takes precedence.
    for (const point of [...points].sort((a, b) => b.path.length - a.path.length)) {
      const { path, group, source, via = [] } = point;
      // Each cluster node applies its own group.
      const stands = group === '${node}' ? ['node0', 'node1'].filter((name) => groups.has(name)) : [group];
      if (stands.length && stands.every((name) => harmlessGroup(harmless, name))) continue;
      // Only a group that an except at, above or below this place names has to be remembered on the way down.
      const matters = except.some((off) => off.group === group && off.path.every((word, i) => i >= path.length || word === path[i]));
      const chain = matters && !via.includes(group) ? [...via, group].sort() : via;
      const here = new Set([...via, group]);
      const excluded = (tokens) => except.some((off) => here.has(off.group) && off.path.every((word, i) => word === tokens[i]));
      if (!groups.has(group) || group.includes('${')) { failed.add(source); continue; }
      for (const each of groups.get(group)) {
        const body = each.tokens.slice(2);
        const places = landing(tree, path, body);
        if (places === null || directive(body, 'apply-groups-except')) { failed.add(source); continue; }
        for (const tokens of places) {
          if (directive(tokens, 'apply-groups')) {
            const nested = { path: tokens.slice(0, -2), group: tokens.at(-1), source, via: chain };
            const key = pointKey(nested);
            if (excluded(nested.path) || seen.has(key)) continue;
            // shortcut: many excepted names can still multiply the chains; past this the group counts as not applied.
            if (points.length >= MAX_POINTS) { failed.add(source); continue; }
            seen.add(key);
            points.push(nested);
            changed = true;
          } else if (!excluded(tokens)) {
            changed = add(tokens, `${group} at ${path.join(' ')}`, { line: each.line, text: each.text, source }) || changed;
          }
        }
      }
    }
    for (const [name, list] of ranges) {
      const members = rangeMembers(list);
      if (!members) { for (const each of list) failed.add(each); continue; }
      for (const each of list) {
        const rest = each.tokens.slice(3);
        if (!rest.length || rest[0] === 'member' || rest[0] === 'member-range' || isDirective(each.tokens)) continue;
        for (const member of members) changed = add(['interfaces', member, ...rest], `range ${name}`, { line: each.line, text: each.text, source: each }) || changed;
      }
    }
  }
  return [...statements, ...added].map((each) => (failed.has(each) ? { ...each, unexpanded: true } : each));
}

/** The statements without the groups that nothing applies, which the device ignores. */
function appliedOnly(statements) {
  const named = new Set(statements.filter(({ tokens }) => isDirective(tokens) && tokens.at(-2) === 'apply-groups').map(({ tokens }) => tokens.at(-1)));
  // A group named by a variable may be any of them.
  if ([...named].some((name) => name.includes('${') && name !== '${node}')) return statements;
  // An apply-path that starts at `groups` or a wildcard reads groups whether or not anything applies them.
  if (statements.some(({ tokens }) => tokens.at(-2) === 'apply-path' && /^\s*(groups\b|<|\*)/.test(tokens.at(-1)))) return statements;
  return statements.filter(({ tokens }) => tokens[0] !== 'groups' || named.has(tokens[1]) || (named.has('${node}') && /^node[01]$/.test(tokens[1])));
}

// ---------------------------------------------------------------- build

/** The routing instances that the interfaces of a list of {type, name} are in; every one of them for no list. */
function instancesOf({ model }, entries) {
  const at = (name) => model.instanceOf.get(name) ?? 'default';
  const zoned = [...model.zones.values()].flatMap((zone) => [...zone.interfaces.keys()]).filter((name) => !MANAGEMENT_PORT.test(name));
  if (!entries.length) return new Set(zoned.map(at));
  return new Set(entries.flatMap(({ type, name }) => {
    if (type === 'interface') return [at(name)];
    if (type === 'routing-instance') return [instanceName(name)];
    return [...(model.zones.get(name)?.interfaces.keys() ?? [])].map(at);
  }));
}

/**
 * One instance is read at a time, so what joins it to another, or lies wholly in others, must not just vanish.
 * `from` and `to` are the instances at each end; `place` says where the statement sits and all it holds.
 */
function acrossInstances(state, { from, to, lines, what, place, scope }) {
  const all = new Set([...from, ...to]);
  if (!from.size || !to.size || (all.size === 1 && all.has(state.instance))) return;
  if (all.has(state.instance)) {
    state.firewall.notUnderstood.push({ ...state.unread({ line: lines[0], text: `${what} joins routing instance ${state.instance} to another` }, place), scope });
    return;
  }
  for (const instance of all) {
    const seen = entry(state.elsewhere, instance, () => new Set());
    for (const line of lines) seen.add(line);
  }
}

/** Every policy and NAT rule set, held against the routing instances of the links it names. */
function checkInstances(state) {
  const { model } = state;
  const zones = (names) => names.filter((name) => name !== 'any' && name !== 'junos-host').map((name) => ({ type: 'zone', name }));
  const policy = (name, raw, from, to, position) => acrossInstances(state, {
    from: instancesOf(state, from), to: instancesOf(state, to), lines: raw.lines, what: `policy ${name}`, scope: 'policy',
    // Which of two such policies comes first matters, so the position is part of the place.
    place: `${position}\n${name}\n${[...raw.texts].sort().join('\n')}`,
  });
  for (const { from, to, rules } of model.pairs.values()) {
    [...rules].forEach(([name, raw], position) => policy(name, raw, zones([from]), zones([to]), `${from} ${to} ${position}`));
  }
  [...model.global].forEach(([name, raw], position) => policy(name, raw,
    zones([...(raw.match.get('from-zone') ?? [])]), zones([...(raw.match.get('to-zone') ?? [])]), `global ${position}`));
  if (model.defaultAction === 'permit') {
    const everywhere = instancesOf(state, []);
    acrossInstances(state, { from: everywhere, to: everywhere, lines: [1], what: 'the default permit', scope: 'policy', place: 'default-policy permit-all' });
  }
  for (const [kind, { ruleSets }] of Object.entries(model.nat)) {
    for (const set of ruleSets.values()) {
      const rules = [...set.rules.values()];
      if (!rules.length || !set.from.length) continue;
      acrossInstances(state, {
        // Without "to" (static NAT also works backwards) the other end may be anywhere.
        from: instancesOf(state, set.from), to: instancesOf(state, set.to), lines: rules.flatMap((rule) => rule.lines),
        what: `${kind} NAT rule set ${set.name}`, scope: 'nat', place: [kind, set.name, ...[...set.texts].sort(), ...rules.flatMap((rule) => [...rule.texts].sort())].join('\n'),
      });
    }
  }
  for (const [instance, lines] of state.elsewhere) {
    state.firewall.notCompared.push({ what: `routing instance ${instance}, compare it on its own`, lines: [...lines].sort((a, b) => a - b) });
  }
}

// Both configs are read in one process, so a running number stands for a long text exactly: no two texts share one.
// shortcut: every text is kept for the life of the process, which suits a command or a worker that compares two
// configs; a long-running process would need the map cleared between comparisons.
const ids = new Map();
function idOf(text) {
  if (!ids.has(text)) ids.set(text, ids.size);
  return ids.get(text);
}

const isRuleText = ({ tokens: [top, section, third, fourth] }) => top === 'security'
  && ((section === 'policies' && (third === 'from-zone' || third === 'global')) || (section === 'nat' && fourth === 'rule-set'));

/** Words followed by the name of an entry whose place among its neighbours matters. */
const ORDERED = words('policy rule term rule-set input-list output-list import export import-rib import-policy instance-import instance-export vrf-import vrf-export apply-groups apply-groups-except community');

/** Numbers are places in an ordered list; everything else is compared as text. */
function compareWords(a, b) {
  for (let i = 0; i < a.length && i < b.length; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length - b.length;
}

/**
 * Statements as one text that does not depend on the order they are written in, except between the entries of an
 * ordered list, which stand in the order they first appear.
 */
function canonical(statements) {
  const first = new Map();
  return statements.map(({ tokens }, index) => ({
    whole: tokens.join(' '),
    key: tokens.map((word, i) => {
      // `policy-options community` defines names in no order; only the actions under `then` have one.
      if (!ORDERED.has(tokens[i - 1]) || (tokens[i - 1] === 'community' && !tokens.slice(0, i - 1).includes('then'))) return word;
      // A community action is a verb and a name, and the two together are the entry.
      const path = tokens.slice(0, tokens[i - 1] === 'community' ? i + 2 : i + 1).join(' ');
      if (!first.has(path)) first.set(path, index);
      return first.get(path);
    }),
  })).sort((a, b) => compareWords(a.key, b.key)).map((each) => each.whole).join('\n');
}

/** What says how the config is put together, or cannot change what is forwarded. */
const isBookkeeping = ({ tokens }) => ['groups', 'system', 'snmp', 'chassis'].includes(tokens[0]) || isDirective(tokens)
  || (tokens[0] === 'interfaces' && (tokens[1] === 'interface-range' || MANAGEMENT_PORT.test(tokens[1] ?? '')));

/**
 * The statements that keys are made from. Where every group and range was applied, they are left out, so that
 * a plain export reads like a `| display inheritance` one. An apply-path may read anything, so it keeps all.
 */
function keyed(statements) {
  const whole = !statements.some((each) => each.unexpanded || each.tokens.includes('apply-path'));
  return statements.filter((each) => each.tokens[0] !== 'version' && each.tokens[1] !== 'host-name' && !(whole && isBookkeeping(each)));
}

/** Where a description or a trace setting stands, below any routing instance. The word elsewhere may be a name. */
const QUIET = [/^interfaces \S+ (unit \S+ )?description /, /^interfaces traceoptions /, /^protocols bgp (group \S+ (neighbor \S+ )?)?description /,
  /^protocols bgp (group \S+ (neighbor \S+ )?)?traceoptions /, /^protocols \S+ traceoptions /, /^routing-options traceoptions /, /^description /,
  /^security (\S+ )?traceoptions /, /^security (ike|ipsec) \S+ \S+ description /, /^security zones security-zone \S+ description /];

/** Whether a policy statement belongs to a policy for traffic to or from the firewall itself. */
function hostPolicies(statements) {
  const names = new Set(statements.filter(({ tokens }) => tokens[1] === 'policies' && tokens[2] === 'global' && tokens.includes('junos-host')).map(({ tokens }) => tokens[4]));
  return ({ tokens }) => (tokens[2] === 'global' ? names.has(tokens[4]) : tokens[3] === 'junos-host' || tokens[5] === 'junos-host');
}

/** Under `system`, what surely has no say in whether a peer comes up. Services count only for DHCP. */
const SYSTEM_QUIET = words('host-name login syslog ntp time-zone name-server');

/**
 * The statements that may decide which routes are learned: all of them, apart from those that surely cannot.
 */
function learningStatements(statements) {
  const own = keyed(statements).filter(({ tokens }) => tokens[0] !== 'system' && tokens[0] !== 'chassis' && tokens[0] !== 'interfaces');
  // keyed() leaves out what a learned route may depend on, and what stands in a group that was not expanded.
  const inHarmless = statements.filter(({ tokens }) => tokens[0] === 'groups' && harmlessGroup(statements.filter((each) => each.tokens[0] === 'groups'), tokens[1]))
    .map((each) => ({ ...each, tokens: each.tokens.slice(2) }));
  // As in keyed(), a range or a group that was applied in full says nothing more.
  const whole = !statements.some((each) => each.unexpanded || each.tokens.includes('apply-path'));
  const rest = [...statements, ...inHarmless].filter(({ tokens }) => (tokens[0] === 'chassis' || tokens[0] === 'interfaces'
    || (tokens[0] === 'system' && !SYSTEM_QUIET.has(tokens[1]) && (tokens[1] !== 'services' || tokens[2]?.startsWith('dhcp'))))
    && !(whole && (isDirective(tokens) || tokens[1] === 'interface-range')));
  // An apply-path fills a prefix list from anywhere in the config.
  if (statements.some(({ tokens }) => tokens.includes('apply-path'))) return statements;
  const host = hostPolicies(statements);
  const reads = statements.some((each) => each.tokens[0] === 'security' && each.tokens[1] === 'policies' && host(each));
  return [...own, ...rest].filter((each) => {
    const [top, second, third, fourth] = each.tokens;
    if (QUIET.some((place) => place.test(`${each.tokens.slice(top === 'routing-instances' ? 2 : 0).join(' ')} `))) return false;
    // A management port learns nothing unless it takes its address from a server.
    if (top === 'interfaces') return !MANAGEMENT_PORT.test(second ?? '') || each.tokens.some((word) => NEGOTIATED.has(word));
    if (top === 'security' && second === 'policies') return (third !== 'from-zone' && third !== 'global') || host(each);
    if (top === 'security' && second === 'nat') return false;
    if (reads) return true;
    if (top === 'applications' || top === 'schedulers') return false;
    return !(top === 'security' && (second === 'address-book' || (second === 'zones' && third === 'security-zone' && each.tokens[4] === 'address-book' && fourth)));
  });
}

/** Keys that are equal on two sides only if the statement, its rule and every definition are the same text. */
function unreadMaker(definitionText) {
  const definitions = idOf(definitionText);
  return ({ line, text }, place = text) => ({ line, text, shared: true, key: `srx:${definitions}:${idOf(place)}` });
}

/** Marks a condition that is true for some traffic and false for other, whatever the other conditions are. */
const REAL = { real: true };
// These divide all users between them, so none is independent of the others.
const USER_CLASSES = new Set(['authenticated-user', 'unauthenticated-user', 'unknown-user']);

const condition = (key, label, lines, extra) => ({ key, label, shared: true, assumption: false, lines, ...extra });

/** Look a name up in the books, the nearest first, and add what it stands for to `into`. */
function resolveAddress(state, books, name, into, lines, seen = new Set()) {
  if (name === 'any') return void into.ranges.push(ANY4, ANY6);
  if (name === 'any-ipv4') return void into.ranges.push(ANY4);
  if (name === 'any-ipv6') return void into.ranges.push(ANY6);
  if (state.model.feeds.has(name)) return void into.conditions.push(condition(`srx:feed:${name}:${state.feedDefinitions}`, `address feed ${name}`, lines, REAL));
  const book = books.find((each) => each.addresses.has(name) || each.sets.has(name));
  if (!book) return void into.problems.push({ line: lines[0], text: `address ${name} is not defined` });
  if (seen.has(name)) return void into.problems.push({ line: lines[0], text: `address set ${name} contains itself` });
  seen.add(name);
  const set = book.sets.get(name);
  if (set) {
    into.problems.push(...set.broken);
    if (!set.members.length) into.problems.push({ line: lines[0], text: `address set ${name} has no members` });
    // A set's members live in the set's own book.
    for (const member of set.members) resolveAddress(state, [book], member, into, lines, new Set(seen));
    return;
  }
  const address = book.addresses.get(name);
  into.problems.push(...address.broken);
  if (address.type === 'range') into.ranges.push(address.range);
  else if (address.type === 'fqdn' && (state.usesDnsNames = true)) into.conditions.push(condition(`fqdn:${address.fqdn}`, `FQDN ${address.fqdn}`, lines, { assumption: true, ...REAL }));
  else if (address.type === 'wildcard') into.conditions.push(condition(`srx:wildcard:${address.wildcard}`, `wildcard address ${address.wildcard}`, lines));
  else if (!address.broken.length) into.problems.push({ line: lines[0], text: `address ${name} has no value` });
}

/** The books a name is looked up in for a zone (or, with null, globally), nearest first. */
function booksFor(model, zone) {
  const own = model.zones.get(zone)?.book;
  const attached = [...model.books.values()].filter((book) => book.attach.includes(zone));
  return [own, ...attached, model.books.get('global')].filter(Boolean);
}

/** Terms of an application or application set; names that cannot be resolved go to `problems`. */
function resolveApplication(model, name, into, line, seen = new Set()) {
  if (name === 'any') return void into.terms.push(term('any'));
  if (seen.has(name)) return void into.problems.push({ line, text: `application set ${name} contains itself` });
  const set = model.applicationSets.get(name) ?? (model.applications.has(name) || !PREDEFINED_SETS.has(name) ? null : { members: PREDEFINED_SETS.get(name), broken: [] });
  if (set) {
    into.problems.push(...set.broken);
    if (!set.members.length) into.problems.push({ line, text: `application set ${name} has no members` });
    for (const member of set.members) resolveApplication(model, member, into, line, new Set([...seen, name]));
    return;
  }
  const app = model.applications.get(name);
  if (!app) {
    for (const each of PREDEFINED.get(name) ?? []) {
      if (each.rpc) into.conditions.push(condition(`srx:rpc:${each.protocol} ${each.rpc}`, `application ${name}`, [line], REAL));
      else into.terms.push(each);
    }
    if (PREDEFINED.has(name)) return;
    return void into.problems.push({ line, text: `application ${name} is not known` });
  }
  into.problems.push(...app.broken);
  if (!app.terms.size && !app.broken.length) into.problems.push({ line, text: `application ${name} has no protocol` });
  for (const fields of app.terms.values()) {
    const { protocol = null, sourcePorts = null, destinationPorts = null, type = null, code = null, typeProtocol = null } = fields;
    const ports = sourcePorts || destinationPorts;
    if (protocol === null || (ports && !PORT_PROTOCOLS.has(protocol)) || (type !== null && protocol !== typeProtocol) || (type === null && code !== null)) {
      if (!app.broken.length) into.problems.push({ line, text: `application ${name} cannot be read` });
      continue;
    }
    into.terms.push({ protocol, sourcePorts, destinationPorts, icmp: type === null ? null : { type, code } });
  }
}

/** Links of the zones, interfaces or routing instances a list of {type, name} stands for. */
function linksOf(state, entries) {
  const names = entries.flatMap(({ type, name }) => {
    if (type === 'interface') return state.links.some((link) => link.name === name) ? [name] : [];
    if (type === 'zone') return state.links.filter((link) => link.zone === name).map((link) => link.name);
    return instanceName(name) === state.instance ? state.links.map((link) => link.name) : [];
  });
  return [...new Set(names)];
}

const zoneLinks = (state, zones) => linksOf(state, [...zones].map((name) => ({ type: 'zone', name })));

/** Which zones a criterion names that do not exist: the statement would otherwise be skipped in silence. */
function checkZones(state, zones, line, scope) {
  for (const zone of zones) {
    if (zone === 'any' || zone === 'junos-host' || state.model.zones.has(zone)) continue;
    // Junos would not commit this. The whole config is the key, so the rule that names the zone is in it.
    state.firewall.notUnderstood.push({ ...state.unread({ line, text: `zone ${zone} is not defined` }, state.everything), scope });
  }
}

function dynamicCondition(state, name, lines) {
  const shared = sharedAppName('srx', name);
  // Junos writes applications in capitals; a lower-case name is a group, which overlaps the applications in it.
  const real = /^junos:[A-Z0-9-]+$/.test(name) && REAL;
  if (shared) return condition(`app:${shared}`, `application ${shared}`, lines, { assumption: true, ...real });
  // A name without "junos:" is the config's own signature, so its definition is part of what it means.
  return condition(`srx:app:${name}${name.startsWith('junos:') ? '' : `:${state.signatureDefinitions}`}`, `application ${name}`, lines, real || {});
}

/** One policy as one rule, plus a drop rule in front when it refuses translated or untranslated packets. */
function policyRules(state, name, raw, from, to) {
  const { model } = state;
  const { match: criteria, lines } = raw;
  const problems = [...raw.broken];
  const incomplete = (what) => problems.push({ line: lines[0], text: `policy ${name} has no ${what}` });
  const conditions = [];
  const side = (field, books) => {
    const into = { ranges: [], conditions: [], problems, negated: raw.flags.has(`${field}-excluded`) };
    if (!criteria.has(field)) incomplete(field);
    for (const each of criteria.get(field) ?? []) resolveAddress(state, books, each, into, lines);
    // What an exclusion does to the IP version it does not mention is not documented.
    if (into.negated && state.forwardsV6 && !(into.ranges.some((each) => each.family === 6) && into.ranges.some((each) => each.family === 4))) {
      problems.push({ line: lines[0], text: `${field}-excluded lists one IP version only` });
    }
    return { ranges: into.ranges, conditions: into.conditions, negated: into.negated };
  };
  const source = side('source-address', booksFor(model, from));
  const destination = side('destination-address', booksFor(model, to));

  const dynamic = [...(criteria.get('dynamic-application') ?? [])];
  const applications = [...(criteria.get('application') ?? [])];
  if (!applications.length && !dynamic.length) incomplete('application');
  const services = { terms: [], conditions: [], negated: false };
  for (const each of applications) {
    if (each === 'junos-defaults') {
      const key = `srx:junos-defaults:${[...dynamic].sort().join(',')}`;
      services.conditions.push(condition(key, 'the default ports of the dynamic application', lines));
    } else resolveApplication(model, each, { terms: services.terms, conditions: services.conditions, problems }, lines[0]);
  }
  if (!applications.length) services.terms.push(term('any'));
  if (dynamic.includes('none')) problems.push({ line: lines[0], text: 'dynamic-application none' });
  else if (dynamic.length && !dynamic.includes('any')) conditions.push(dynamic.map((each) => dynamicCondition(state, each, lines)));

  const listed = (field, make) => {
    const values = [...(criteria.get(field) ?? [])];
    if (values.length && !values.includes('any')) conditions.push(values.map(make));
  };
  listed('url-category', (each) => condition(`srx:url-category:${each}:${state.categoryDefinitions}`, `URL category ${each}`, lines, REAL));
  listed('source-identity', (each) => condition(`srx:user:${each}`, `user ${each}`, lines, USER_CLASSES.has(each) ? {} : REAL));
  listed('source-end-user-profile', (each) => condition(`srx:device-profile:${each}:${state.profileDefinitions}`, `end user profile ${each}`, lines));
  if (raw.scheduler !== null) {
    const body = model.schedulers.get(raw.scheduler);
    const when = body && scheduleCondition(state, raw.scheduler, body, lines);
    if (when) conditions.push([when]);
    if (!body) problems.push({ line: lines[0], text: `scheduler ${raw.scheduler} is not defined` });
  }
  if (!raw.action) incomplete('action');

  const place = [...raw.texts].sort().join('\n');
  const rule = {
    name, lines, in: from === null ? zoneLinks(state, state.fromZones(criteria)) : zoneLinks(state, [from]),
    out: to === null ? zoneLinks(state, state.toZones(criteria)) : zoneLinks(state, [to]),
    match: { families: [4, 6], source, destination, destinationView: 'translated', dnat: 'either', services, conditions },
    action: raw.action ?? 'drop', snat: null, unread: problems.map((each) => state.unread(each, place)),
  };
  if (raw.inspection.length) state.firewall.notCompared.push({ what: `inspection profiles on rule ${name}`, lines: raw.inspection });
  const refused = raw.flags.has('drop-translated') ? state.translating : raw.flags.has('drop-untranslated') ? 'none' : null;
  if (refused === null || (Array.isArray(refused) && !refused.length)) return [rule];
  return [{ ...rule, name: `${name} (${refused === 'none' ? 'untranslated' : 'translated'} destination)`, match: { ...rule.match, dnat: refused }, action: 'drop' }, rule];
}

/**
 * The orders Junos may try policies in. Juniper says that a policy without a dynamic application, or with "none",
 * ends the lookup wherever it stands ("dynamic-application (Security Policies)"), other material that policies are
 * tried as written. Where "any" stands, and whether a zone pair's policies for applications come before a global
 * policy without one, is not said. The last one is the order without a condition.
 */
const ORDERS = [
  { label: 'the policies are tried as written', written: true },
  { label: '"any" counts as an application, global policies without one come before zone policies for applications', anyEndsLookup: false, globalFirst: true },
  { label: '"any" counts as no application, global policies without one come before zone policies for applications', anyEndsLookup: true, globalFirst: true },
  { label: '"any" counts as no application, zone policies come before global ones', anyEndsLookup: true, globalFirst: false },
  { label: '', anyEndsLookup: false, globalFirst: false },
];

const isUnified = (raw) => raw.match.has('dynamic-application') && !raw.match.get('dynamic-application').has('none');

/** The policies, given as written (zone pairs, then global), in one of the orders. Each kind keeps its own order. */
function ordered(entries, { written, anyEndsLookup, globalFirst }) {
  if (written) return entries;
  const rank = ({ raw, global }) => {
    const unified = isUnified(raw) && !(anyEndsLookup && raw.match.get('dynamic-application').has('any'));
    if (global) return unified ? 3 : globalFirst ? 1 : 2;
    return unified ? (globalFirst ? 2 : 1) : 0;
  };
  return [...entries].sort((a, b) => rank(a) - rank(b));
}

/** What a policy does with a session. An unread one could do anything, so it is like no other. */
function effectOf({ raw, made }) {
  if (made.some((each) => each.unread.length)) return made[0].name;
  const then = raw.texts.flatMap((text) => (text.includes(' then ') ? [text.slice(text.indexOf(' then ') + 6)] : []));
  return JSON.stringify([raw.action, ...then.filter((each) => !/^(log|count)\b/.test(each)).sort()]);
}

// Addresses and services are not weighed: two policies for the same zones are taken to overlap.
const sharesZone = (a, b) => a === null || b === null || [...a].some((zone) => b.has(zone));

/** Whether an order can decide anything differently from the one without a condition. */
function orderMatters(entries) {
  const places = ORDERS.map((order) => new Map(ordered(entries, order).map((each, place) => [each, place])));
  const usual = places.at(-1);
  const effects = new Map(entries.map((each) => [each, effectOf(each)]));
  // Policies without a dynamic application keep their order among themselves in every order.
  return entries.some((one) => isUnified(one.raw) && entries.some((other) => effects.get(one) !== effects.get(other)
    && sharesZone(one.from, other.from) && sharesZone(one.to, other.to)
    && places.some((place) => (place.get(one) < place.get(other)) !== (usual.get(one) < usual.get(other)))));
}

/**
 * The rules of the policies. Where the order is not settled and matters, every order is written out in turn, each
 * under a condition that both sides share, so that first match follows exactly one of them.
 */
function inPolicyOrder(entries) {
  const usual = ordered(entries, ORDERS.at(-1)).flatMap((each) => each.made);
  if (!orderMatters(entries)) return usual;
  const copies = ORDERS.slice(0, -1).flatMap((order, i) => ordered(entries, order).flatMap((each) => each.made.map((rule) => ({
    ...rule,
    name: `${rule.name} (policy order ${i + 1})`,
    match: {
      ...rule.match,
      conditions: [...rule.match.conditions, [condition(`srx:policy order ${i + 1}`, `Junos policy order is not settled; here ${order.label}`, rule.lines)]],
    },
  }))));
  return [...copies, ...usual];
}

const CONTEXT_RANK = ['interface', 'zone', 'routing-instance'];
const rankOf = (entries) => (entries.length ? Math.min(...entries.map((each) => CONTEXT_RANK.indexOf(each.type))) : CONTEXT_RANK.length);

/** The rule sets of one NAT kind that reach a link here, the most specific context first. */
function rankedSets(state, kind) {
  return [...state.model.nat[kind].ruleSets.values()].map((set) => {
    if (!set.from.length) state.firewall.notUnderstood.push({ ...state.unread({ line: set.rules.values().next().value?.lines[0] ?? 1, text: `NAT rule set ${set.name} has no "from"` }, state.everything), scope: 'nat' });
    checkZones(state, [...set.from, ...set.to].filter((each) => each.type === 'zone').map((each) => each.name), set.from[0]?.line ?? set.to[0]?.line, 'nat');
    return {
      set,
      // Junos compares the destination context first, then the source.
      rank: 4 * rankOf(set.to) + rankOf(set.from),
      in: linksOf(state, set.from),
      out: set.to.length ? linksOf(state, set.to) : 'any',
    };
  }).filter((each) => each.in.length && (each.out === 'any' || each.out.length)).sort((a, b) => a.rank - b.rank);
}

/**
 * Whether a packet that no rule of a more specific rule set matches still reaches a less specific one is not
 * documented. So on the links both sets cover, the less specific rules get a yes/no condition. Returns the
 * link pairs a rule of `current` applies to, each with its conditions.
 */
function fallThrough(state, sets, current) {
  const every = state.links.map((link) => link.name);
  let pieces = [{ in: current.in, out: current.out, conditions: [] }];
  for (const other of sets) {
    if (other.rank >= current.rank || !other.set.rules.size) continue;
    const text = [other, current].flatMap(({ set }) => [set.name, ...[...set.texts].sort(), ...[...set.rules.values()].flatMap((rule) => [...rule.texts].sort())]);
    const { key } = state.unread({ line: 0, text: '' }, `fall-through ${text.join('\n')}`);
    const extra = [condition(`srx:nat-fallthrough:${key}`, `a less specific NAT rule set (${current.set.name}) is still tried after ${other.set.name}`, [])];
    pieces = pieces.flatMap((piece) => {
      const from = piece.in.filter((name) => other.in.includes(name));
      // An "out" of 'any' overlaps everything.
      const outs = piece.out === 'any' ? every : piece.out;
      const to = other.out === 'any' ? outs : outs.filter((name) => other.out.includes(name));
      if (!from.length || !to.length) return [piece];
      const rest = { ...piece, in: piece.in.filter((name) => !from.includes(name)) };
      const beside = { ...piece, in: from, out: outs.filter((name) => !to.includes(name)) };
      const both = { in: from, out: other.out === 'any' ? piece.out : to, conditions: [...piece.conditions, extra] };
      return [rest, beside, both].filter((each) => each.in.length && (each.out === 'any' || each.out.length));
    });
  }
  return pieces;
}

/** The model's rules for one NAT rule: one for each set of links with its own conditions. */
const onPieces = (pieces, name, unique, kind, make) => pieces.map((piece, i) => make(piece, i ? unique(`${name} (${i + 1})`, kind) : name));

/** Addresses, ports and services of a NAT rule's match, on the original or translated packet. */
function natMatch(state, kind, raw, problems) {
  const books = booksFor(state.model, null);
  const criteria = raw.match;
  const line = raw.lines[0];
  const side = (field) => {
    const into = { ranges: (criteria.get(field) ?? []).map(rangeOf), conditions: [], problems };
    for (const name of criteria.get(`${field}-name`) ?? []) resolveAddress(state, books, name, into, raw.lines);
    if (!criteria.has(field) && !criteria.has(`${field}-name`)) return null;
    return { ranges: into.ranges, conditions: into.conditions, negated: false };
  };
  const source = side('source-address');
  const destination = side('destination-address');
  if (kind === 'source' ? !source && !destination : !destination) problems.push({ line, text: 'the NAT rule has no address to match' });

  const applications = { terms: [], conditions: [], problems };
  for (const name of criteria.get('application') ?? []) resolveApplication(state.model, name, applications, line);
  if (applications.conditions.length) problems.push({ line, text: 'a NAT rule that matches an RPC application' });
  const sourcePorts = criteria.get('source-port') ?? [null];
  const destinationPorts = criteria.get('destination-port') ?? [null];
  let protocols = criteria.get('protocol') ?? ['any'];
  if (criteria.has('source-port') || criteria.has('destination-port')) protocols = protocols[0] === 'any' ? [...PORT_PROTOCOLS] : protocols.filter((each) => PORT_PROTOCOLS.has(each));
  let terms = protocols.flatMap((protocol) => sourcePorts.flatMap((from) => destinationPorts.map((to) => ({ protocol, sourcePorts: from, destinationPorts: to, icmp: null }))));
  if (criteria.has('application')) {
    if (['protocol', 'source-port', 'destination-port'].some((each) => criteria.has(each))) problems.push({ line, text: 'application together with protocol or port' });
    terms = applications.terms;
  }
  return {
    families: [4, 6], source: source ?? anyAddress(), destination: destination ?? anyAddress(), destinationView: 'original', dnat: 'either',
    services: { terms, conditions: [], negated: false }, conditions: [],
  };
}

const LIMIT = 1000;

/** Every number in a list of inclusive ranges, or null when there are more than LIMIT. */
function eachOf(ranges) {
  const values = [];
  for (const [low, high] of ranges) {
    for (let value = low; value <= high; value++) {
      if (values.length >= LIMIT) return null;
      values.push(value);
    }
  }
  return values;
}

/** The prefix a static NAT rule maps to, or null. */
function staticTarget(state, raw) {
  if (raw.then.type === 'prefix') return raw.then.prefix ? rangeOf(raw.then.prefix) : null;
  const into = { ranges: [], conditions: [], problems: [] };
  if (raw.then.name !== undefined) resolveAddress(state, booksFor(state.model, null), raw.then.name, into, raw.lines);
  return into.ranges.length === 1 && !into.conditions.length && !into.problems.length ? into.ranges[0] : null;
}

/** Destination and port pieces of a static NAT rule; also used backwards for the server's own sessions. */
function staticTranslation(state, raw, match, problems) {
  const target = staticTarget(state, raw);
  const [outside, extra] = match.destination.ranges;
  const fail = (text) => { problems.push({ line: raw.lines[0], text }); return null; };
  if (!target || !outside || extra || match.destination.conditions.length || target.family !== outside.family || target.high - target.low !== outside.high - outside.low) {
    return fail('static NAT whose two prefixes do not map one to one');
  }
  const ports = raw.match.get('destination-port') ?? [];
  const mapped = raw.then.mappedPort;
  if (mapped && (ports.length !== 1 || ports[0][1] - ports[0][0] !== mapped[1] - mapped[0])) return fail('mapped-port that does not line up with destination-port');
  return {
    family: outside.family, outside, target,
    ports: mapped ? [{ low: BigInt(ports[0][0]), high: BigInt(ports[0][1]), toLow: BigInt(mapped[0]) }] : [],
    realPorts: mapped ? [mapped] : ports,
  };
}

/** Destination and port pieces of a destination NAT pool: every matched value becomes the one pool value. */
function poolTranslation(state, raw, match, problems) {
  const fail = (text) => { problems.push({ line: raw.lines[0], text }); return null; };
  const pool = state.model.nat.destination.pools.get(raw.then.pool);
  if (!pool) return fail(`NAT pool ${raw.then.pool} is not defined`);
  problems.push(...pool.broken);
  const [to, extra] = pool.ranges;
  if (!to || extra || to.low !== to.high) return fail(`NAT pool ${raw.then.pool} is not one address, so which one is used cannot be told`);
  if (match.destination.conditions.length || match.destination.ranges.some((each) => each.family !== to.family)) return fail('destination NAT on a name or across IP versions');
  const addresses = eachOf(match.destination.ranges.map(({ low, high }) => [low, high]));
  const ports = pool.port === null ? [] : eachOf((raw.match.get('destination-port') ?? []).map(([low, high]) => [BigInt(low), BigInt(high)]));
  if (!addresses || !ports || (pool.port !== null && !ports.length)) return fail('destination NAT that maps too many values to one');
  return {
    family: to.family,
    map: addresses.map((value) => ({ low: value, high: value, toLow: to.low })),
    ports: ports.map((value) => ({ low: value, high: value, toLow: BigInt(pool.port) })),
  };
}

function buildNat(state) {
  const { firewall } = state;
  for (const set of state.model.nat.source.ruleSets.values()) {
    if (!set.from.some((each) => each.type === 'zone' && each.name === 'junos-host')) continue;
    const lines = [...set.from, ...set.to].map((each) => each.line).concat([...set.rules.values()].flatMap((rule) => rule.lines));
    firewall.notCompared.push({ what: 'traffic from the firewall itself (source NAT from junos-host)', lines: [...new Set(lines)].sort((a, b) => a - b) });
  }
  const names = new Set();
  const unique = (name, kind) => {
    const chosen = names.has(name) ? `${name} (${kind})` : name;
    names.add(chosen);
    return chosen;
  };
  const reverse = [];
  for (const kind of ['static', 'destination']) {
    const sets = rankedSets(state, kind);
    for (const current of sets) {
      for (const [ruleName, raw] of current.set.rules) {
        const problems = [...raw.broken];
        const match = natMatch(state, kind, raw, problems);
        const name = unique(`${current.set.name}/${ruleName}`, kind);
        let translation = null;
        if (kind === 'static') {
          translation = staticTranslation(state, raw, match, problems);
          if (translation) {
            const { outside, target } = translation;
            translation.map = [{ low: outside.low, high: outside.high, toLow: target.low }];
          }
        } else if (raw.then.type === 'pool') translation = poolTranslation(state, raw, match, problems);
        else if (raw.then.type !== 'off') problems.push({ line: raw.lines[0], text: 'the NAT rule has no action' });
        const unread = problems.map((each) => state.unread(each, [...current.set.texts, ...raw.texts].sort().join('\n')));
        // An unread rule ignores its links and conditions, so it is never split.
        const pieces = unread.length ? [{ in: current.in, conditions: [] }] : fallThrough(state, sets, { ...current, out: 'any' });
        firewall.dnat.push(...onPieces(pieces, name, unique, kind, (piece, pieceName) => ({
          name: pieceName, lines: raw.lines, in: piece.in, originalOut: 'any', match: { ...match, conditions: piece.conditions },
          family: translation?.family ?? match.destination.ranges[0]?.family ?? 4,
          map: translation?.map ?? [], ports: translation?.ports ?? [], forcesOut: null, unread,
        })));
        if (kind !== 'static' || !translation) continue;
        // Static NAT read backwards: the real host leaving through the "from" side gets the public address.
        const clientPorts = raw.match.get('source-port') ?? [null];
        const terms = translation.realPorts.length || raw.match.has('source-port')
          ? [...PORT_PROTOCOLS].flatMap((protocol) => (translation.realPorts.length ? translation.realPorts : [null])
            .flatMap((from) => clientPorts.map((to) => ({ protocol, sourcePorts: from, destinationPorts: to, icmp: null }))))
          : anyService().terms;
        const clients = raw.match.has('source-address') || raw.match.has('source-address-name');
        reverse.push(...onPieces(pieces, `${name} reverse`, unique, kind, (piece, pieceName) => ({
          name: pieceName, lines: raw.lines, in: 'any', out: piece.in, outView: 'final',
          match: {
            families: [translation.family], source: { ranges: [translation.target], conditions: [], negated: false },
            destination: clients ? match.source : anyAddress(), destinationView: 'translated', dnat: 'either',
            services: { terms, conditions: [], negated: false }, conditions: piece.conditions,
          },
          to: { kind: 'mapped', ranges: [], map: [{ low: translation.target.low, high: translation.target.high, toLow: translation.outside.low }] },
          unread,
        })));
      }
    }
  }
  firewall.snat.push(...reverse);

  const sets = rankedSets(state, 'source');
  for (const current of sets) {
    for (const [ruleName, raw] of current.set.rules) {
      const problems = [...raw.broken];
      const match = { ...natMatch(state, 'source', raw, problems), destinationView: 'translated' };
      const to = { kind: 'none', ranges: [], map: [] };
      if (raw.then.type === 'interface') to.kind = 'egress-address';
      else if (raw.then.type === 'pool') {
        const pool = state.model.nat.source.pools.get(raw.then.pool);
        problems.push(...(pool?.broken ?? []));
        if (pool?.ranges.length) Object.assign(to, { kind: 'pool', ranges: pool.ranges });
        else problems.push({ line: raw.lines[0], text: `NAT pool ${raw.then.pool} is not defined or has no address` });
      } else if (raw.then.type !== 'off') problems.push({ line: raw.lines[0], text: 'the NAT rule has no action' });
      const unread = problems.map((each) => state.unread(each, [...current.set.texts, ...raw.texts].sort().join('\n')));
      const pieces = unread.length ? [{ in: current.in, out: current.out, conditions: [] }] : fallThrough(state, sets, current);
      firewall.snat.push(...onPieces(pieces, unique(`${current.set.name}/${ruleName}`, 'source'), unique, 'source', (piece, name) => ({
        name, lines: raw.lines, in: piece.in, out: piece.out, outView: 'final', match: { ...match, conditions: piece.conditions }, to, unread,
      })));
    }
  }
}

const inside = (prefix, family, value) => {
  const { low, high } = rangeOf(prefix);
  return prefix.family === family && value >= low && value <= high;
};

/** NAT addresses inside a connected subnet need proxy ARP to be reached; say when it is missing. */
function noteProxyArp(state) {
  const { firewall, model } = state;
  const used = [
    ...firewall.dnat.flatMap((rule) => rule.match.destination.ranges.filter((each) => each.low === each.high).map((each) => ({ family: each.family, value: each.low }))),
    ...firewall.snat.flatMap((rule) => rule.to.ranges.map((each) => ({ family: each.family, value: each.low }))),
  ];
  const seen = new Set();
  for (const { family, value } of used) {
    const text = formatIp({ family, value });
    if (family !== 4 || seen.has(text) || model.proxyArp.has(text)) continue;
    seen.add(text);
    if (firewall.links.some((link) => link.addresses.some((each) => each.value === value && each.family === family))) continue;
    const link = firewall.links.find((each) => each.addresses.some((prefix) => inside(prefix, family, value)));
    if (link) firewall.notCompared.push({ what: `proxy ARP: NAT uses ${text}, in the subnet of ${link.name}, with no proxy-arp statement`, lines: [] });
  }
}

/** Junos takes the address marked primary, otherwise the numerically lowest one. */
const primaryFirst = (a, b) => Number(Boolean(a.virtual)) - Number(Boolean(b.virtual)) || Number(b.primary) - Number(a.primary) || (a.value < b.value ? -1 : a.value > b.value ? 1 : 0);

function buildLinks(state, unexpanded) {
  const { model, firewall } = state;
  // A missing family may be in a group that was not applied: then it cannot be told.
  const takes = (port, family) => port?.families.has(family) || (unexpanded ? null : false);
  const zoneOf = new Map();
  const zoneLines = new Map();
  for (const [zone, { interfaces }] of model.zones) {
    for (const [name, lines] of interfaces) {
      if (zoneOf.has(name)) firewall.notUnderstood.push({ ...state.unread({ line: lines[0], text: `${name} is in two zones` }), scope: 'links' });
      zoneOf.set(name, zone);
      zoneLines.set(name, lines);
    }
  }
  for (const name of new Set([...model.interfaces.keys(), ...zoneOf.keys()])) {
    if (MANAGEMENT_PORT.test(name) || (model.instanceOf.get(name) ?? 'default') !== state.instance) continue;
    const port = model.interfaces.get(name);
    const lines = [...new Set([...(port?.lines ?? []), ...(zoneLines.get(name) ?? [])])];
    if (port?.bridged && zoneOf.has(name)) firewall.notUnderstood.push({ ...state.unread({ line: lines[0], text: `${name} switches in a security zone (transparent mode)` }), scope: 'links' });
    firewall.links.push({
      name, zone: zoneOf.get(name) ?? null, kind: /^(st0|gr-|ip-|lt-)/.test(name) ? 'tunnel' : 'port',
      addresses: [...(port?.addresses ?? [])].filter((each) => !(each.family === 6 && each.value >> 118n === 0x3fan))
        .sort(primaryFirst).map(({ family, value, length }) => ({ family, value, length })),
      dynamicAddress: port?.dynamic ?? false,
      carries: { 4: takes(port, 'inet'), 6: model.inet6 === 'drop' ? false : takes(port, 'inet6') },
      enabled: !model.disabled.has(name) && !model.disabled.has(name.split('.')[0]),
      lines,
    });
  }
  state.links = firewall.links;
}

function buildRoutes(state) {
  const { model, firewall } = state;
  const unknown = (route, text) => firewall.notUnderstood.push({ ...state.unread({ line: route.lines[0], text: `${text}: route ${formatIp(route.prefix)}/${route.prefix.length}` }, `${text}: ${[...route.said].sort().join('\n')}`), scope: 'routes' });
  const connected = (address) => firewall.links.find((link) => link.enabled && link.addresses.some((prefix) => inside(prefix, address.family, address.value)));
  for (const route of model.routes.filter((each) => each.instance === state.instance)) {
    const { prefix, lines } = route;
    const add = (out, nextHop, preference) => firewall.routes.push({ family: prefix.family, prefix: { family: prefix.family, value: prefix.value, length: prefix.length }, out, nextHop, preference, lines });
    if (route.drop) add('drop', null, route.preference);
    else if (!route.hops.size) unknown(route, 'route with no next hop');
    const used = new Map();
    for (const [name, hop] of route.hops) {
      const preference = hop.preference ?? route.preference;
      const address = parseIp(name);
      const link = address
        ? (hop.via ? firewall.links.find((each) => each.name === hop.via) : connected(address))
        : firewall.links.find((each) => each.name === unitName(name));
      if (!link) { unknown(route, 'next hop that is not on a connected network'); continue; }
      if (!link.enabled) continue;
      // Two next hops of equal preference share the traffic, and which one a session takes cannot be told.
      if (used.has(preference)) unknown(route, 'more than one next hop with the same preference');
      used.set(preference, true);
      add(link.name, address ? formatIp(address) : null, preference);
    }
  }
}

// Global settings that decide how frames are switched.
const isSwitching = ([top, second]) => ['switch-options', 'ethernet-switching-options', 'bridge-domains', 'wlan'].includes(top)
  || (top === 'protocols' && ['l2-learning', 'dot1x', 'rstp', 'mstp', 'vstp'].includes(second))
  || (top === 'services' && second === 'captive-portal') || (top === 'forwarding-options' && second === 'storm-control-profiles');
const FILTER_FAMILIES = new Set(['ethernet-switching', 'bridge', 'any']);

/** Whether this is a description, at one of the places where one can stand. Elsewhere the word is a name. */
const describes = ([top, , third, , fifth]) => (top === 'vlans' && third === 'description')
  || (top === 'interfaces' && (third === 'description' || (third === 'unit' && fifth === 'description')));

/** The config by what hangs on what: statements of each port and VLAN, and who belongs to whom. */
function switching(statements) {
  const ports = new Map();
  const vlans = new Map();
  const members = new Map(); // aggregate or redundant interface -> the ports in it
  for (const each of statements) {
    const { tokens } = each;
    if (describes(tokens)) continue;
    if (tokens[0] === 'interfaces' && tokens[1] !== undefined) {
      entry(ports, tokens[1], () => []).push(each);
      if (tokens[2]?.endsWith('-options') && (tokens[3] === '802.3ad' || tokens[3] === 'redundant-parent') && tokens[4] !== undefined) {
        entry(members, tokens[4], () => new Set()).add(tokens[1]);
      }
    } else if (tokens[0] === 'vlans' && tokens[1] !== undefined) {
      const vlan = entry(vlans, tokens[1], () => ({ name: tokens[1], id: tokens[1] === 'default' ? '1' : null, l3: null, listed: [], statements: [] }));
      vlan.statements.push(each);
      if (tokens[2] === 'vlan-id') vlan.id = tokens[3];
      if (tokens[2] === 'l3-interface' && tokens[3] !== undefined) vlan.l3 = unitName(tokens[3]);
      if (tokens[2] === 'interface' && tokens[3] !== undefined) vlan.listed.push(unitName(tokens[3]));
    }
  }
  return { ports, vlans, members, global: statements.filter(({ tokens }) => isSwitching(tokens)), statements };
}

/** The statements of one unit and of its port, without what the unit does at the IP layer. */
function wireOf(wiring, name) {
  const [port, unit] = name.split('.');
  const own = (wiring.ports.get(port) ?? []).filter(({ tokens }) => (tokens[2] !== 'unit' || tokens[3] === unit)
    && (tokens[4] !== 'family' || !['inet', 'inet6'].includes(tokens[5]) || tokens[6] === 'mtu' || tokens[6] === 'no-neighbor-learn'));
  // An aggregate or redundant interface hangs on its member ports.
  return [...own, ...[...(wiring.members.get(port) ?? [])].flatMap((member) => wiring.ports.get(member) ?? [])];
}

/** The ports of a VLAN, as unit names. */
function portsOf(wiring, vlan) {
  const found = new Set(vlan.listed);
  for (const [port, list] of wiring.ports) {
    const units = new Map();
    for (const { tokens } of list) {
      if (tokens[2] !== 'unit' || tokens[5] !== 'ethernet-switching') continue;
      const named = entry(units, tokens[3], () => []);
      if (tokens[6] === 'vlan' && tokens[7] === 'members' && tokens[8] !== undefined) named.push(tokens[8]);
    }
    const native = list.some(({ tokens }) => tokens.at(-2) === 'native-vlan-id' && tokens.at(-1) === vlan.id);
    for (const [unit, named] of units) {
      const holds = named.some((member) => {
        const range = /^(\d+)-(\d+)$/.exec(member);
        return member === vlan.name || member === 'all' || member === vlan.id || (range && Number(vlan.id) >= Number(range[1]) && Number(vlan.id) <= Number(range[2]));
      });
      // A switching port that names no VLAN is in the default one.
      if (holds || native || (!named.length && vlan.id === '1')) found.add(`${port}.${unit}`);
    }
  }
  return [...found];
}

/** The statements that decide how a VLAN's frames get in: the VLAN, its ports, their filters. */
function vlanStatements(wiring, vlan) {
  const own = [...vlan.statements, ...portsOf(wiring, vlan).flatMap((name) => wireOf(wiring, name))];
  // `filter input NAME` of a unit, a unit's family, or a VLAN's forwarding options.
  const filters = new Set(own.flatMap(({ tokens }) => {
    const at = (tokens[0] === 'vlans' ? [3] : [4, 6]).find((each) => tokens[each] === 'filter');
    return at !== undefined && tokens[at + 2] !== undefined ? [tokens[at + 2]] : [];
  }));
  const applied = wiring.statements.filter(({ tokens }) => tokens[0] === 'firewall' && tokens[1] === 'family' && FILTER_FAMILIES.has(tokens[2])
    && filters.has(tokens[4]));
  return [...own, ...applied, ...wiring.global];
}

const linesOf = (statements) => [...new Set(statements.map((each) => each.line))].sort((a, b) => a - b);
const wholeNumber = (text) => (/^\d+$/.test(text ?? '') ? Number(text) : null);

// What is known to put no port into a VLAN that the port's own config does not name.
const QUIET_PROTOCOLS = words('bgp ospf ospf3 isis rip ripng router-advertisement pim igmp mld bfd mpls ldp rsvp msdp lldp rstp mstp vstp stp igmp-snooping');
const KNOWN_VLAN = words('vlan-id l3-interface description interface forwarding-options');
const KNOWN_PORT = words('description disable native-vlan-id mtu speed link-mode hold-time traps no-traps vlan-tagging flexible-vlan-tagging encapsulation gigether-options ether-options redundant-ether-options aggregated-ether-options');
const KNOWN_SWITCHING = words('interface-mode port-mode vlan filter native-vlan-id');

// What cannot change which wire or VLAN a link is on. MTU is listed as not compared instead.
const OFF_WIRE = words('description traps no-traps speed link-mode duplex mtu auto-negotiation no-auto-negotiation hold-time');

/** The word of an interface statement that says what it sets. */
function settingOf(tokens) {
  if (tokens[2] === 'unit') return tokens[4] === 'family' ? tokens[6] : tokens[4];
  return tokens[2]?.endsWith('-options') ? tokens[3] : tokens[2];
}

/** Where a statement of 802.1X or a voice VLAN names a VLAN: the position of the name, or -1. */
function vlanNameAt([top, second, third, fourth, fifth, sixth, seventh]) {
  if (top === 'protocols' && second === 'dot1x' && third === 'authenticator') {
    if (fourth === 'static') return sixth === 'vlan-assignment' ? 6 : -1;
    if (sixth === 'guest-vlan' || sixth === 'server-reject-vlan') return 6;
    return (sixth === 'server-fail' || sixth === 'server-fail-voip') && seventh === 'vlan-name' ? 7 : -1;
  }
  const voice = (top === 'switch-options' || top === 'ethernet-switching-options') && second === 'voip' && third === 'interface';
  return voice && fifth === 'vlan' ? 5 : -1;
}

/**
 * The statements as facts about the wire: what has no effect on it is left out, a VLAN goes by its ID where it has
 * one, and the default mode and VLAN are written out, so that two ways of saying the same give the same text.
 */
function wireFacts(wiring, statements) {
  const vlanName = (word) => wiring.vlans.get(word)?.id ?? word;
  const facts = new Set();
  const modes = new Map();
  for (const { tokens } of statements) {
    if (tokens[0] === 'interfaces' && OFF_WIRE.has(settingOf(tokens))) continue;
    // How fast spanning tree opens a port does not change what the port is on.
    if (tokens[0] === 'protocols' && /stp$/.test(tokens[1])
      && ((tokens.at(-3) === 'interface' && tokens.at(-1) === 'edge') || (tokens.at(-4) === 'interface' && tokens.at(-2) === 'mode'))) continue;
    // A VLAN's ID goes only where its name stands.
    const named = vlanNameAt(tokens);
    let words = tokens.map((word, i) => (i === named || (i === 1 && tokens[0] === 'vlans') || (tokens[i - 2] === 'vlan' && tokens[i - 1] === 'members') ? vlanName(word) : word));
    if (words[0] === 'interfaces' && words[5] === 'ethernet-switching') {
      const port = words.slice(0, 6).join(' ');
      const unit = entry(modes, port, () => ({ mode: 'access', named: false }));
      if (words[6] === 'interface-mode' || words[6] === 'port-mode') { unit.mode = words[7]; continue; }
      if (words[6] === 'vlan' && words[7] === 'members') unit.named = true;
      if (words.length === 6) continue;
    }
    facts.add(words.join(' '));
  }
  for (const [port, { mode, named }] of modes) {
    facts.add(`${port} interface-mode ${mode}`);
    if (!named) facts.add(`${port} vlan members 1`);
  }
  return canonical([...facts].map((fact) => ({ tokens: fact.split(' ') })));
}

/** Whether a statement might put a port into a VLAN in a way this reader does not follow. */
function mightSupply({ tokens }, switchingPorts) {
  const [top, second, third] = tokens;
  if (top === 'protocols') return !QUIET_PROTOCOLS.has(second) && !(second === 'l2-learning' && third === 'global-mode');
  if (top === 'switch-options' || top === 'ethernet-switching-options' || top === 'wlan') return true;
  if (top === 'vlans') return third !== undefined && !KNOWN_VLAN.has(third);
  if (top !== 'interfaces' || !switchingPorts.has(second)) return false;
  if (third !== 'unit') return third !== undefined && !KNOWN_PORT.has(third);
  const [, , , , part, family, option] = tokens;
  if (part === 'family') return family === 'ethernet-switching' && option !== undefined && !KNOWN_SWITCHING.has(option);
  return part !== undefined && !['description', 'disable', 'vlan-id', 'traps', 'no-traps'].includes(part);
}

/** What each link hangs on. An irb with no port that is up is down, where the config shows all of its ports. */
function buildAttachments(state, wiring) {
  const { model, firewall } = state;
  const switchingPorts = new Set([...wiring.ports].filter(([, list]) => list.some(({ tokens }) => tokens[5] === 'ethernet-switching')).map(([name]) => name));
  const allShown = !wiring.statements.some((each) => mightSupply(each, switchingPorts)) && !wiring.statements.some(({ tokens, unexpanded }) => unexpanded || tokens[0] === 'bridge-domains'
    || (tokens[0] === 'vlans' && tokens[2] === 'vxlan') || (tokens[0] === 'routing-instances' && (tokens[2] === 'vlans' || tokens[2] === 'bridge-domains')));
  const down = (name) => model.disabled.has(name) || model.disabled.has(name.split('.')[0]);
  for (const link of firewall.links) {
    const [port] = link.name.split('.');
    let found = wireOf(wiring, link.name);
    let vlan = null;
    if (port === 'irb' || port === 'vlan') {
      const served = [...wiring.vlans.values()].filter((each) => each.l3 === link.name);
      if (served.length === 1) vlan = wholeNumber(served[0].id);
      found = [...found, ...served.flatMap((each) => vlanStatements(wiring, each))];
      if (allShown && served.every((each) => portsOf(wiring, each).every(down))) link.enabled = false;
    } else if (port.startsWith('reth')) {
      // How many such interfaces the cluster holds decides whether this one exists.
      found = [...found, ...wiring.statements.filter(({ tokens }) => tokens[0] === 'chassis' && tokens[1] === 'cluster')];
    } else if (port === 'st0') {
      const tunnels = wiring.statements.filter(({ tokens }) => tokens[0] === 'security' && tokens[1] === 'ipsec' && tokens[2] === 'vpn' && tokens[4] === 'bind-interface' && unitName(tokens[5] ?? '') === link.name)
        .map(({ tokens }) => tokens[3]);
      const vpns = wiring.statements.filter(({ tokens }) => tokens[0] === 'security' && tokens[1] === 'ipsec' && tokens[2] === 'vpn' && tunnels.includes(tokens[3]));
      const gateways = new Set(vpns.filter(({ tokens }) => tokens[4] === 'ike' && tokens[5] === 'gateway').map(({ tokens }) => tokens[6]));
      found = [...found, ...vpns, ...wiring.statements.filter(({ tokens }) => tokens[0] === 'security' && tokens[1] === 'ike' && tokens[2] === 'gateway' && gateways.has(tokens[3]))];
    }
    if (port !== 'irb' && port !== 'vlan' && port !== 'st0') {
      const tag = wholeNumber(found.find(({ tokens }) => tokens[2] === 'unit' && tokens[4] === 'vlan-id')?.tokens[5]);
      const native = wholeNumber(found.find(({ tokens }) => tokens[2] === 'native-vlan-id')?.tokens[3]);
      if (tag !== native) vlan = tag;
    }
    link.attachment = { key: `srx:${idOf(`${link.name}\n${wireFacts(wiring, found)}`)}`, vlan, lines: linesOf(found) };
  }
}

/** A VLAN with no routed interface still joins its ports to each other, which no link pair shows. */
function noteSwitching(state, wiring) {
  for (const vlan of wiring.vlans.values()) {
    if (vlan.l3 !== null || portsOf(wiring, vlan).length < 2) continue;
    const statements = [...new Set(vlanStatements(wiring, vlan))];
    state.firewall.notUnderstood.push({
      line: linesOf(vlan.statements)[0], text: `VLAN ${vlan.name} switches between ports, which is not compared`,
      shared: true, key: `srx:l2:${idOf(wireFacts(wiring, statements))}`, scope: 'links',
    });
  }
}

/** A statement without the routing instance it stands in. */
const atTable = (tokens) => (tokens[0] === 'routing-instances' ? tokens.slice(2) : tokens);

/**
 * A route that a forwarding table export policy rejects stays in the routing table and is not used. Only policies
 * that do nothing but accept and share load are passed over.
 */
function noteForwardingExport(state, statements) {
  for (const { tokens, line } of statements) {
    if (tokens[0] === 'routing-instances' && tokens[1] !== state.instance) continue;
    const [top, table, direction, name] = atTable(tokens);
    if (top !== 'routing-options' || table !== 'forwarding-table' || direction !== 'export' || name === undefined) continue;
    const policy = statements.filter(({ tokens: each }) => each[0] === 'policy-options' && each[1] === 'policy-statement' && each[2] === name);
    const changes = policy.some(({ tokens: each }) => {
      const at = each[3] === 'term' ? 5 : 3;
      return each[at] === 'then' && !['accept', 'load-balance'].includes(each[at + 1]);
    });
    if (policy.length && !changes) continue;
    state.firewall.notUnderstood.push({ ...state.unread({ line, text: `forwarding-table export policy ${name}` }, `forwarding-table ${name}\n${canonical(policy)}`), scope: 'routes' });
  }
}

/** Auto route insertion: a route to each traffic selector's remote prefix through the bound tunnel. */
function buildSelectorRoutes(state) {
  const { model, firewall } = state;
  for (const { bind, remotes } of model.vpns.values()) {
    if (bind !== null && (model.instanceOf.get(bind) ?? 'default') !== state.instance) continue;
    const link = firewall.links.find((each) => each.name === bind);
    for (const remote of remotes) {
      const { prefix, line } = remote;
      // What a selector for everything inserts is not certain.
      if (!link || !prefix || prefix.length === 0) {
        firewall.notUnderstood.push({ ...state.unread(remote, remote.place), scope: 'routes' });
        continue;
      }
      if (!link.enabled) continue;
      firewall.routes.push({ family: prefix.family, prefix, out: link.name, nextHop: null, preference: 5, lines: [line] });
    }
  }
}

/** Filters on transit interfaces can drop or divert anything, so each is an unread rule in a stage of its own. */
function buildFilters(state, statements) {
  const { model, firewall } = state;
  const rules = [];
  const diverts = statements.some(({ tokens }) => tokens[0] === 'firewall' && ['routing-instance', 'next-interface', 'next-ip', 'next-ip6'].some((word) => tokens.includes(word)));
  for (const link of firewall.links) {
    if (link.name.startsWith('lo0')) continue;
    for (const { direction, filter, line, text } of model.interfaces.get(link.name)?.filters ?? []) {
      // Filters can call other filters, so one that redirects anywhere counts for every applied filter.
      if (diverts) model.steering.push({ line, text });
      const name = `filter ${filter} on ${link.name} ${direction}`;
      if (rules.some((rule) => rule.name === name)) continue;
      rules.push({
        name, lines: [line], in: direction === 'input' ? [link.name] : 'any', out: direction === 'output' ? [link.name] : 'any',
        match: { families: [4, 6], source: anyAddress(), destination: anyAddress(), destinationView: 'translated', dnat: 'either', services: anyService(), conditions: [] },
        action: 'drop', snat: null, unread: [state.unread({ line, text }, name)],
      });
    }
  }
  if (rules.length) firewall.stages.push({ rules, otherwise: [{ in: 'any', out: 'any', action: 'permit' }] });
}

/** IPv6 is only forwarded through policies in flow mode. */
function ipv6Rule(state) {
  const { model, firewall } = state;
  if (model.inet6 === 'flow-based' || !firewall.links.some((link) => link.addresses.some((each) => each.family === 6))) return null;
  const conditions = model.inet6 ? [] : [[condition('srx:ipv6-mode-default', 'this platform drops IPv6 unless flow mode is configured', [])]];
  return {
    name: model.inet6 === 'packet-based' ? 'IPv6 is packet-based' : 'IPv6 forwarding is not in flow mode',
    lines: model.inet6Lines, in: 'any', out: 'any',
    match: { families: [6], source: anyAddress(), destination: anyAddress(), destinationView: 'translated', dnat: 'either', services: anyService(), conditions },
    action: model.inet6 === 'packet-based' ? 'permit' : 'drop', snat: null, unread: [],
  };
}

/** Logical systems and routing instances with interfaces: the user picks one. */
function selectContext(statements, context) {
  if (statements.some((each) => each.tokens[0] === 'tenants')) throw new ReaderError('This config uses tenant systems, which samewall does not read.');
  const systems = [...new Set(statements.filter((each) => each.tokens[0] === 'logical-systems' && each.tokens[1]).map((each) => each.tokens[1]))];
  const instances = [...new Set(statements.filter(({ tokens }) => tokens[0] === 'routing-instances' && tokens[2] === 'interface' && !MANAGEMENT_PORT.test(tokens[3] ?? '')).map((each) => each.tokens[1]))];
  const choices = systems.length || instances.length ? ['default', ...systems, ...instances] : ['default'];
  if (context === undefined && choices.length > 1) throw new ReaderError(`This config holds several contexts. Pick one: ${choices.join(', ')}.`, choices);
  const chosen = context ?? 'default';
  if (!choices.includes(chosen)) throw new ReaderError(`There is no context ${chosen} in this config. It has: ${choices.join(', ')}.`, choices);
  const root = statements.filter((each) => each.tokens[0] !== 'logical-systems');
  if (!systems.includes(chosen)) return { statements: root, instance: chosen };
  const own = statements.filter((each) => each.tokens[0] === 'logical-systems' && each.tokens[1] === chosen).map((each) => ({ ...each, tokens: each.tokens.slice(2) }));
  if (own.some(({ tokens }) => tokens[0] === 'routing-instances' && tokens[2] === 'interface')) throw new ReaderError(`Routing instances inside logical system ${chosen} are not read.`);
  // The physical interfaces and device-wide settings live at the root.
  const ports = new Set(own.filter((each) => each.tokens[0] === 'interfaces').map((each) => each.tokens[1]));
  const shared = root.filter(({ tokens }) => (tokens[0] === 'interfaces' && tokens[2] !== 'unit' && ports.has(tokens[1]))
    || tokens[0] === 'system' || tokens[0] === 'apply-groups' || tokens[0] === 'groups' || (tokens[0] === 'security' && tokens[1] === 'forwarding-options'));
  return { statements: [...shared, ...own], instance: 'default' };
}

/**
 * Read a Junos SRX config, `display set` or curly.
 * @param {string} text
 * @param {{context?: string}} [options] the logical system or routing instance, `default` for the main one
 * @returns {import('../model.js').Firewall}
 * @throws {ReaderError} when the text is not a whole config, or a context must be picked
 */
export function readSrx(text, { context } = {}) {
  const parsed = statementsOf(String(text).replace(/^\uFEFF/, ''));
  if (parsed.truncated) throw new ReaderError('This config is cut off: a { block is never closed.');
  const { statements, instance } = selectContext(appliedOnly(inherit(parsed.statements.flatMap(oneAttributeEach))), context);
  const model = newModel();
  for (const { tokens, line, text: source, unexpanded } of statements) addStatement({ model, line, text: source, tokens, unexpanded }, tokens);
  if (![...model.zones.values()].some((zone) => zone.interfaces.size)) {
    throw new ReaderError('No security zone with an interface was found. Paste the whole output of "show configuration".');
  }

  const firewall = newFirewall('srx');
  firewall.name = model.name;
  const defining = keyed(statements);
  const definitionText = canonical(defining.filter((each) => !isRuleText(each)));
  const unread = unreadMaker(definitionText);
  const digest = (start) => idOf(canonical(defining.filter((each) => each.tokens.join(' ').startsWith(start))));
  const state = {
    model, firewall, unread, instance, links: [], elsewhere: new Map(), everything: canonical(defining),
    feedDefinitions: digest('security dynamic-address'),
    categoryDefinitions: `${digest('security utm')}:${digest('security content-security')}`,
    profileDefinitions: digest('services user-identification'),
    signatureDefinitions: digest('services application-identification'),
  };
  for (const each of model.outside) firewall.notUnderstood.push({ ...unread(each, each.place), scope: each.scope });
  // A line that could not be split into words has no path, so its line number stands for its place.
  for (const each of parsed.bad) firewall.notUnderstood.push({ ...unread(each, `${each.line} ${each.text}`), text: 'a statement that could not be read …', scope: 'policy' });
  // A deactivate that removes nothing means we did not understand what it switches off.
  for (const each of parsed.unmatched) firewall.notUnderstood.push({ ...unread(each, each.tokens.join(' ')), text: `deactivate ${shown(each.tokens)}`, scope: 'policy' });

  buildLinks(state, statements.some((each) => each.unexpanded));
  const wiring = switching(statements);
  // Before the routes: an irb that is down carries none.
  buildAttachments(state, wiring);
  noteSwitching(state, wiring);
  buildRoutes(state);
  noteForwardingExport(state, statements);
  buildSelectorRoutes(state);
  checkInstances(state);
  state.forwardsV6 = model.inet6 !== 'drop' && firewall.links.some((link) => link.addresses.some((each) => each.family === 6));
  buildNat(state);
  // The model cannot say "translates to something unknown", so an unread NAT rule also blocks "same" from outside.
  for (const rule of [...firewall.dnat, ...firewall.snat.filter((each) => each.in !== 'any')]) {
    for (const each of rule.unread) firewall.notUnderstood.push({ ...each, scope: 'nat' });
  }
  state.translating = firewall.dnat.filter((rule) => rule.map.length || rule.ports.length || rule.unread.length).map((rule) => rule.name);

  const everyZone = [...model.zones.keys()];
  const named = (criteria, field) => {
    const zones = [...(criteria.get(field) ?? [])];
    return !zones.length || zones.includes('any') ? everyZone : zones;
  };
  state.fromZones = (criteria) => named(criteria, 'from-zone');
  state.toZones = (criteria) => named(criteria, 'to-zone');

  const rules = [];
  const first = ipv6Rule(state);
  if (first) rules.push(first);
  const entries = [];
  for (const { from, to, rules: list } of model.pairs.values()) {
    checkZones(state, [from, to], list.values().next().value.lines[0], 'policy');
    for (const [name, raw] of list) {
      entries.push({ raw, global: false, from: new Set([from]), to: new Set([to]), made: policyRules(state, `${from} to ${to}/${name}`, raw, from, to) });
    }
  }
  const zonesIn = (raw, field) => (!raw.match.has(field) || raw.match.get(field).has('any') ? null : raw.match.get(field));
  for (const [name, raw] of model.global) {
    const toZones = [...(raw.match.get('to-zone') ?? [])];
    if (toZones.length && toZones.every((zone) => zone === 'junos-host')) {
      firewall.notCompared.push({ what: 'traffic to the firewall itself (junos-host policies)', lines: raw.lines });
      continue;
    }
    const fromZones = [...(raw.match.get('from-zone') ?? [])];
    if (fromZones.length && fromZones.every((zone) => zone === 'junos-host')) {
      firewall.notCompared.push({ what: 'traffic from the firewall itself (junos-host policies)', lines: raw.lines });
      continue;
    }
    checkZones(state, [...fromZones, ...toZones], raw.lines[0], 'policy');
    entries.push({ raw, global: true, from: zonesIn(raw, 'from-zone'), to: zonesIn(raw, 'to-zone'), made: policyRules(state, `global/${name}`, raw, null, null) });
  }
  rules.push(...inPolicyOrder(entries));
  // Interfaces outside every zone forward nothing, whatever the default policy says.
  const zoned = zoneLinks(state, everyZone);
  const otherwise = [{ in: 'any', out: 'any', action: 'drop' }];
  if (model.defaultAction === 'permit') otherwise.unshift({ in: zoned, out: zoned, action: 'permit' });
  // A policy may bear the name this reader gives a rule of its own.
  const names = new Set();
  for (const rule of rules) {
    while (names.has(rule.name)) rule.name = `${rule.name} (again)`;
    names.add(rule.name);
  }
  firewall.stages.push({ rules, otherwise });
  buildFilters(state, statements);
  noteProxyArp(state);
  const resolvers = statements.filter(({ tokens }) => {
    const at = tokens[0] === 'groups' ? 2 : 0;
    return tokens[at] === 'system' && (tokens[at + 1] === 'name-server' || tokens[at + 1] === 'static-host-mapping');
  });
  if (state.usesDnsNames && resolvers.length) {
    firewall.notCompared.push({ what: 'name resolution (name servers, static-host-mapping), which decides what a DNS name address matches', lines: resolvers.map((each) => each.line) });
  }
  if (model.scheduleLines.length) {
    firewall.notCompared.push({ what: 'the clock and time zone, which decide when schedules apply', lines: model.timeZoneLines.length ? model.timeZoneLines : model.scheduleLines });
  }

  // What shares traffic between equal routes: the forwarding table's export policy, the hash, static metrics.
  const exports = ({ tokens }) => atTable(tokens)[0] === 'routing-options' && atTable(tokens)[1] === 'forwarding-table';
  const spread = statements.some((each) => exports(each) && atTable(each.tokens)[2] === 'export');
  const sharing = statements.filter((each) => {
    const [top, ...rest] = atTable(each.tokens);
    if (exports(each) || (spread && top === 'policy-options')) return true;
    if (top === 'forwarding-options') return ['hash-key', 'enhanced-hash-key', 'load-balance'].some((word) => rest.includes(word));
    return top === 'routing-options' && (rest[0] === 'static' || rest[2] === 'static') && rest.includes('metric');
  });
  firewall.tieKey = `srx:${idOf(canonical(sharing))}`;

  const dynamic = [...new Set(model.dynamic)];
  const learnedKey = dynamic.length ? `srx:${idOf(canonical(learningStatements(statements)))}` : '';
  const learnedLines = [...new Set(model.dynamicLines)].sort((a, b) => a - b);
  firewall.learnsRoutes = { yes: dynamic.length > 0, why: dynamic.join(', '), key: learnedKey, lines: learnedLines, byLease: dynamic.some((why) => /^(DHCP|PPPoE)/.test(why)) };
  if (model.steering.length) {
    firewall.steersTraffic = {
      yes: true, why: 'filter-based or application-based forwarding', lines: model.steering.map((each) => each.line),
      key: `srx:${idOf(definitionText)}`,
    };
  }
  for (const [what, lines] of model.notCompared) firewall.notCompared.push({ what, lines: [...lines] });
  firewall.notUnderstood.sort((a, b) => a.line - b.line);
  return firewall;
}
