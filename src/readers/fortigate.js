// FortiGate (FortiOS) config to the Firewall model.
// Every statement in a section that changes what happens to a packet is used, listed as having no
// effect, or recorded as unread or not understood. A value left out is the FortiOS default.

import { ANY4, ANY6, ReaderError, anyMatch, anyService, newFirewall } from '../model.js';
import { formatIp, parseIp, parsePrefix, rangeOf, widthOf } from '../ip.js';
import { sharedAppName } from '../app-names.js';

const words = (text) => new Set(text.split(/\s+/).filter(Boolean));

// ---- text to tree ----

/** Split into statements. A quoted value may run over several lines (certificates, messages). */
function statements(text) {
  const list = [];
  const source = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  const lines = source.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const first = lines[i].trim();
    if (first === '' || first.startsWith('#')) continue;
    if (/^[\w.~-]+ (\([^)]*\) )?[#$](\s|$)/.test(first)) continue; // CLI prompt
    const start = i;
    const tokens = [];
    let token = null;
    let quote = '';
    let at = 0;
    let row = first;
    for (;;) {
      if (at >= row.length) {
        if (!quote) break;
        if (++i >= lines.length) throw new ReaderError(`The config is cut off: the quoted value that starts on line ${start + 1} never ends.`);
        token += '\n';
        row = lines[i];
        at = 0;
        continue;
      }
      const char = row[at++];
      if (char === '\\' && quote !== "'" && at < row.length) token = (token ?? '') + row[at++];
      else if (quote) {
        if (char === quote) quote = '';
        else token += char;
      } else if (char === '"' || char === "'") {
        quote = char;
        token ??= '';
      } else if (/\s/.test(char)) {
        if (token !== null) tokens.push(token);
        token = null;
      } else token = (token ?? '') + char;
    }
    if (token !== null) tokens.push(token);
    list.push({ line: start + 1, last: i + 1, tokens, text: lines.slice(start, i + 1).join('\n').trim() });
  }
  return list;
}

const newNode = (line) => ({ line, end: line, props: new Map(), children: new Map(), entries: new Map(), extra: [], body: [] });

/** Apply "delete", "purge" or "move" to a table, as the CLI would. */
function editTable(table, verb, [id, where, other], statement) {
  const refuse = () => new ReaderError(`Line ${statement.line}: "${shown(statement.text)}" names an entry that is not in the config before it.`);
  if (verb === 'purge') table.entries.clear();
  else if (verb === 'delete') {
    if (!table.entries.delete(id)) throw refuse();
  } else {
    if (!table.entries.has(id) || !table.entries.has(other) || id === other || !['before', 'after'].includes(where)) throw refuse();
    const moved = table.entries.get(id);
    const order = [...table.entries].filter(([key]) => key !== id);
    order.splice(order.findIndex(([key]) => key === other) + (where === 'after' ? 1 : 0), 0, [id, moved]);
    table.entries = new Map(order);
  }
}

function parseTree(text) {
  const root = newNode(1);
  const stack = [{ node: root, type: 'root' }];
  let sawConfig = false;
  for (const statement of statements(text)) {
    const [verb, ...rest] = statement.tokens;
    // Real configs nest a handful deep; every line is copied into each open block.
    if (stack.length > 64) throw new ReaderError(`Line ${statement.line}: "config" blocks are nested too deep for a FortiGate config.`);
    const top = stack.at(-1);
    for (const { node } of stack.slice(1)) node.body.push(statement.text);
    const close = () => {
      const { node } = stack.pop();
      node.end = statement.last;
    };
    if (verb === 'config' && rest.length) {
      const name = rest.join(' ');
      if (!top.node.children.has(name)) top.node.children.set(name, newNode(statement.line));
      stack.push({ node: top.node.children.get(name), type: 'config' });
      sawConfig = true;
    } else if (top.type === 'root') {
      if (!sawConfig && verb !== 'end') continue; // text before the config starts
      throw new ReaderError(`Line ${statement.line} is outside any "config" block. The config is cut or is not a FortiGate config.`);
    } else if (verb === 'edit' && top.type === 'config' && rest.length) {
      const id = rest.join(' ');
      if (!top.node.entries.has(id)) top.node.entries.set(id, newNode(statement.line));
      stack.push({ node: top.node.entries.get(id), type: 'edit' });
    } else if (verb === 'next' && top.type === 'edit') close();
    else if (verb === 'end') {
      if (top.type === 'edit') close();
      close();
    } else if (top.type === 'config' && ['delete', 'purge', 'move'].includes(verb)) {
      editTable(top.node, verb, rest, statement);
    } else {
      if ((verb === 'set' || verb === 'unset') && rest.length) {
        const [key, ...values] = rest;
        if (verb === 'unset') top.node.props.delete(key);
        else top.node.props.set(key, { key, values, line: statement.line, text: statement.text });
      } else top.node.extra.push(statement);
    }
  }
  if (!sawConfig) throw new ReaderError('This does not look like a FortiGate config: there is no "config" block.');
  if (stack.length > 1) throw new ReaderError('The config is cut off: a "config" or "edit" block is never closed with "end".');
  return root;
}

// ---- small readers ----

const value = (node, key, fallback = '') => node.props.get(key)?.values[0] ?? fallback;
const values = (node, key) => node.props.get(key)?.values ?? [];
const span = (node) => Array.from({ length: node.end - node.line + 1 }, (_, i) => node.line + i);
/** What may be shown of a config line: never a value, which can be a password or a key. */
const shown = (text) => {
  const [verb, name] = text.split(/\s+/, 2);
  // In broken input a value can stand on a line of its own, so only a known command is ever repeated.
  if (!/^(config|edit|set|unset|append|next|end|select|unselect|clear|delete|purge|move|rename|clone)$/.test(verb)) return 'a line that is not FortiOS syntax';
  return /^(set|unset|append|select|unselect|clear)$/.test(verb) && name ? `${verb} ${name} …` : `${verb} …`;
};
/** A statement's shown is the reader's own wording; without it the text is a config line. The key keeps everything. */
const unreadEntry = (statement, key, place = '') => ({ line: statement.line, text: statement.shown ?? `${place}${shown(statement.text)}`, key, shared: true });

/** Statements of a node the reader has no meaning for. */
function strangers(node, known, knownChildren = []) {
  const found = [...node.props.values()].filter((prop) => !known.has(prop.key));
  found.push(...node.extra);
  for (const [name, child] of node.children) {
    const empty = !child.entries.size && !child.props.size && !child.extra.length && !child.children.size;
    if (!empty && !knownChildren.includes(name)) found.push({ line: child.line, text: `config ${name}`, shown: `config ${name}` });
  }
  return found;
}

/** "a.b.c.d m.m.m.m" or "address/length" to a prefix; null when the mask has holes or the text is bad. */
function prefixOf(parts) {
  if (parts.length === 1) return parsePrefix(parts[0]);
  const ip = parseIp(parts[0]);
  const mask = parseIp(parts[1]);
  if (!ip || !mask || ip.family !== 4 || mask.family !== 4) return null;
  const bits = mask.value.toString(2).padStart(32, '0');
  return /^1*0*$/.test(bits) ? { ...ip, length: bits.replace(/0/g, '').length } : null;
}

function rangeFrom(low, high, family) {
  const from = parseIp(low);
  const to = parseIp(high || low);
  if (!from || !to || from.family !== family || to.family !== family || from.value > to.value) return null;
  return { family, low: from.value, high: to.value };
}

function subtractRanges(ranges, holes) {
  let left = ranges;
  for (const hole of holes) {
    left = left.flatMap((each) => {
      if (each.family !== hole.family || hole.high < each.low || hole.low > each.high) return [each];
      const parts = [];
      if (each.low < hole.low) parts.push({ family: each.family, low: each.low, high: hole.low - 1n });
      if (each.high > hole.high) parts.push({ family: each.family, low: hole.high + 1n, high: each.high });
      return parts;
    });
  }
  return left;
}

const intersectRanges = (ranges, only) => ranges
  .filter((each) => each.family === only.family && each.low <= only.high && each.high >= only.low)
  .map((each) => ({ family: each.family, low: each.low > only.low ? each.low : only.low, high: each.high < only.high ? each.high : only.high }));

// ---- services ----

const WEEK = new Set(['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']);

const port = (protocol, number) => ({ protocol, sourcePorts: null, destinationPorts: [number, number], icmp: null });
const span16 = (protocol) => ({ protocol, sourcePorts: null, destinationPorts: [1, 65535], icmp: null });
const anyProtocol = (protocol) => ({ protocol, sourcePorts: null, destinationPorts: null, icmp: null });

// Used only when the config does not define the name itself (a backup lists all of them).
const PREDEFINED = new Map([
  ['ALL', [anyProtocol('any')]],
  ['ALL_TCP', [span16(6)]],
  ['ALL_UDP', [span16(17)]],
  ['ALL_ICMP', [anyProtocol(1)]],
  ['PING', [{ ...anyProtocol(1), icmp: { type: 8, code: null } }]],
  ['HTTP', [port(6, 80)]],
  ['HTTPS', [port(6, 443)]],
  ['DNS', [port(6, 53), port(17, 53)]],
  ['SSH', [port(6, 22)]],
  ['TELNET', [port(6, 23)]],
  ['SMTP', [port(6, 25)]],
  ['SMB', [port(6, 445)]],
  ['RDP', [port(6, 3389)]],
]);

// Predefined in FortiOS, but their exact ports are not confirmed here: they stay a condition.
const PREDEFINED_UNLISTED = words(`AFS3 AH ALL_ICMP6 AOL BGP CVSPSERVER DCE-RPC DHCP DHCP6 ESP FINGER FTP FTP_GET FTP_PUT GOPHER GRE GTP
  H323 IKE IMAP IMAPS INFO_ADDRESS INFO_REQUEST IRC Internet-Locator-Service KERBEROS L2TP LDAP LDAP_UDP LDAPS MGCP MMS MS-SQL MYSQL
  NFS NNTP NTP NetMeeting ONC-RPC OSPF PC-Anywhere PING6 POP3 POP3S PPTP QUAKE QUIC RADIUS RADIUS-OLD RAUDIO REXEC RIP RLOGIN RSH RTSP
  SAMBA SCCP SIP SIP-MSNmessenger SMTPS SNMP SOCKS SQUID SYSLOG TALK TFTP TIMESTAMP TRACEROUTE UUCP VDOLIVE VNC WAIS WINFRAME WINS
  X-WINDOWS`);

const SERVICE_KEYS = words('protocol tcp-portrange udp-portrange sctp-portrange protocol-number icmptype icmpcode uuid comment color category visibility fabric-object helper proxy session-ttl tcp-halfclose-timer tcp-halfopen-timer tcp-timewait-timer tcp-rst-timer udp-idle-timer check-reset-range app-service-type global-object');

function portTerms(protocol, text) {
  const [destination, source, extra] = text.split(':');
  const range = (part) => {
    const match = /^(\d+)(?:-(\d+))?$/.exec(part);
    if (!match) return null;
    const low = Number(match[1]);
    const high = Number(match[2] ?? match[1]);
    return low <= high && high <= 65535 ? [low, high] : null;
  };
  const destinationPorts = range(destination);
  const sourcePorts = source === undefined ? null : range(source);
  if (extra !== undefined || !destinationPorts || destinationPorts[1] === 0 || (source !== undefined && !sourcePorts)) return null;
  return { protocol, sourcePorts, destinationPorts, icmp: null };
}

/** Terms of one custom service, or null when it says something this reader cannot use. */
function customTerms(node) {
  if (strangers(node, SERVICE_KEYS).length) return null;
  if (value(node, 'proxy', 'disable') !== 'disable' || value(node, 'app-service-type', 'disable') !== 'disable') return null;
  const protocol = value(node, 'protocol', 'TCP/UDP/SCTP');
  if (protocol === 'ICMP' || protocol === 'ICMP6') {
    const number = protocol === 'ICMP' ? 1 : 58;
    if (!node.props.has('icmptype')) return node.props.has('icmpcode') ? null : [anyProtocol(number)];
    const code = node.props.has('icmpcode') ? Number(value(node, 'icmpcode')) : null;
    return [{ ...anyProtocol(number), icmp: { type: Number(value(node, 'icmptype')), code } }];
  }
  if (protocol === 'IP') {
    const number = Number(value(node, 'protocol-number', '0'));
    return Number.isInteger(number) && number >= 0 && number <= 255 ? [anyProtocol(number === 0 ? 'any' : number)] : null;
  }
  // 7.6 spells the default with UDP-Lite. Its ports are a list of their own, which makes a service unread.
  if (protocol !== 'TCP/UDP/SCTP' && protocol !== 'TCP/UDP/UDP-Lite/SCTP') return null;
  const terms = [['tcp-portrange', 6], ['udp-portrange', 17], ['sctp-portrange', 132]]
    .flatMap(([key, number]) => values(node, key).map((text) => portTerms(number, text)));
  return terms.length && terms.every(Boolean) ? terms : null;
}

// The settings that define each address type.
const ADDRESS_FIELDS = new Map([
  ['ipmask', ['subnet']], ['ipprefix', ['ip6']], ['iprange', ['start-ip', 'end-ip']], ['fqdn', ['fqdn']],
  ['wildcard-fqdn', ['wildcard-fqdn']], ['geography', ['country']], ['wildcard', ['wildcard']],
  ['mac', ['macaddr', 'start-mac', 'end-mac']], ['interface-subnet', ['interface', 'subnet']],
  ['dynamic', ['sub-type', 'filter', 'sdn', 'obj-id', 'obj-tag', 'obj-type', 'organization', 'epg-name', 'subnet-name',
    'sdn-addr-type', 'clearpass-spt', 'fsso-group', 'policy-group', 'sdn-tag']],
]);

const PORT_FORWARD_PROTOCOLS = new Map([['tcp', 6], ['udp', 17], ['sctp', 132], ['icmp', 1]]);

// ---- documented defaults ----

const defaults = (empty, pairs) => new Map([
  ...[...words(empty)].map((key) => [key, '']),
  ...pairs.split('|').map((pair) => pair.trim()).filter(Boolean).map((pair) => [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)]),
]);

// From the FortiOS 7.4.4 CLI reference. A statement at its default is what a backup leaves out.
// match-vip is not listed: its default changes between releases.
const DEFAULTS = new Map([
  ['firewall policy', defaults(`
    application-list auth-cert auth-redirect-addr av-profile casb-profile cifs-profile comments custom-log-fields
    decrypted-traffic-mirror diameter-filter-profile diffservcode-forward diffservcode-rev dlp-profile
    dnsfilter-profile dstaddr dstaddr6 dstintf emailfilter-profile file-filter-profile fsso-agent-for-ntlm fsso-groups
    groups icap-profile identity-based-route internet-service-custom internet-service-custom-group
    internet-service-group internet-service-name internet-service-src-custom internet-service-src-custom-group
    internet-service-src-group internet-service-src-name internet-service6-custom internet-service6-custom-group
    internet-service6-group internet-service6-name internet-service6-src-custom internet-service6-src-custom-group
    internet-service6-src-group internet-service6-src-name ips-sensor ips-voip-filter network-service-dynamic
    network-service-src-dynamic ntlm-enabled-browsers pcp-poolname per-ip-shaper policy-expiry-date-utc poolname
    poolname6 profile-group redirect-url replacemsg-override-group rtp-addr schedule sctp-filter-profile service
    session-ttl sgt src-vendor-mac srcaddr srcaddr6 srcintf ssh-filter-profile tos tos-mask traffic-shaper
    traffic-shaper-reverse users videofilter-profile virtual-patch-profile vlan-filter voip-profile vpntunnel
    waf-profile wanopt-peer wanopt-profile webfilter-profile webproxy-forward-server webproxy-profile ztna-ems-tag
    ztna-ems-tag-secondary ztna-geo-tag`,
  `
    action=deny | anti-replay=enable | auth-path=disable | auto-asic-offload=enable | block-notification=disable |
    captive-portal-exempt=disable | capture-packet=disable | delay-tcp-npu-session=disable | diffserv-copy=disable |
    diffserv-forward=disable | diffserv-reverse=disable | disclaimer=disable | dsri=disable | dstaddr-negate=disable |
     dynamic-shaping=disable | email-collect=disable | fec=disable |
    firewall-session-dirty=check-all | fixedport=disable | geoip-anycast=disable | geoip-match=physical-location |
    http-policy-redirect=disable | inbound=disable | inspection-mode=flow | internet-service=disable |
    internet-service-negate=disable | internet-service-src=disable | internet-service-src-negate=disable |
    internet-service6=disable | internet-service6-negate=disable | internet-service6-src=disable |
    internet-service6-src-negate=disable | ippool=disable | logtraffic=utm | logtraffic-start=disable |
    match-vip-only=disable | nat=disable | nat46=disable | nat64=disable | natinbound=disable | natip=0.0.0.0 0.0.0.0 |
    natoutbound=disable | np-acceleration=enable | ntlm=disable | ntlm-guest=disable | outbound=enable |
    passive-wan-health-measurement=disable | pcp-inbound=disable | pcp-outbound=disable | permit-any-host=disable |
    permit-stun-host=disable | policy-expiry=disable | policy-expiry-date=0000-00-00 00:00:00 | port-preserve=enable |
    profile-protocol-options=default | profile-type=single | radius-mac-auth-bypass=disable |
    reputation-direction=destination | reputation-direction6=destination | reputation-minimum=0 | reputation-minimum6=0 |
    rtp-nat=disable | schedule-timeout=disable | send-deny-packet=disable | service-negate=disable | sgt-check=disable |
    srcaddr-negate=disable |  ssh-policy-redirect=disable | ssl-ssh-profile=no-inspection |
    status=enable | tcp-mss-receiver=0 | tcp-mss-sender=0 | tcp-session-without-syn=disable | timeout-send-rst=disable |
    tos-negate=disable | utm-status=disable | uuid=00000000-0000-0000-0000-000000000000 | vlan-cos-fwd=255 |
    vlan-cos-rev=255 | wanopt=disable | wanopt-detection=active | wanopt-passive-opt=default | wccp=disable |
    webcache=disable | webcache-https=disable | ztna-device-ownership=disable | ztna-policy-redirect=disable |
    ztna-status=disable | ztna-tags-match-logic=or |`)],
  ['firewall address', defaults(`
    associated-interface comment country epg-name filter fqdn fsso-group hw-model hw-vendor interface macaddr name
    obj-id obj-tag organization os policy-group sdn sdn-tag subnet-name sw-version tag-detection-level tag-type tenant
    wildcard-fqdn ip category`,
  `
    allow-routing=disable | cache-ttl=0 | clearpass-spt=unknown | color=0 | end-ip=0.0.0.0 | fabric-object=disable |
    node-ip-only=disable | obj-type=ip | route-tag=0 | sdn-addr-type=private | start-ip=0.0.0.0 | sub-type=sdn |
    subnet=0.0.0.0 0.0.0.0 | type=ipmask | uuid=00000000-0000-0000-0000-000000000000 | wildcard=0.0.0.0 0.0.0.0 |`)],
  ['firewall service custom', defaults(`
    app-category application category comment fqdn icmpcode icmptype iprange sctp-portrange session-ttl tcp-portrange
    udp-portrange udplite-portrange`,
  `
    app-service-type=disable | check-reset-range=default | color=0 | fabric-object=disable | helper=auto |
    protocol=TCP/UDP/SCTP | protocol-number=0 | proxy=disable | tcp-halfclose-timer=0 | tcp-halfopen-timer=0 |
    tcp-rst-timer=0 | tcp-timewait-timer=0 | udp-idle-timer=0 | uuid=00000000-0000-0000-0000-000000000000 |`)],
  ['firewall vip', defaults(`
    comment extaddr extintf extip extport gslb-domain-name gslb-hostname http-cookie-domain http-cookie-path
    http-ip-header-name ipv6-mappedip ipv6-mappedport mapped-addr mappedip mappedport monitor server-type service
    src-filter srcintf-filter ssl-certificate ssl-hpkp-backup ssl-hpkp-primary ssl-hpkp-report-uri`,
  `
    add-nat46-route=enable | arp-reply=enable | color=0 | dns-mapping-ttl=0 | gratuitous-arp-interval=0 |
    h2-support=enable | h3-support=disable | http-cookie-age=60 | http-cookie-domain-from-host=disable |
    http-cookie-generation=0 | http-cookie-share=same-ip | http-ip-header=disable | http-multiplex=disable |
    http-multiplex-max-concurrent-request=0 | http-multiplex-max-request=0 | http-multiplex-ttl=15 |
    http-redirect=disable | https-cookie-secure=disable | id=0 | ldb-method=static | max-embryonic-connections=1000 |
    nat-source-vip=disable | nat44=enable | nat46=disable | one-click-gslb-server=disable | outlook-web-access=disable |
    persistence=none | portforward=disable | portmapping-type=1-to-1 | protocol=tcp | src-vip-filter=disable |
    ssl-accept-ffdhe-groups=enable | ssl-algorithm=high | ssl-client-fallback=enable | ssl-client-rekey-count=0 |
    ssl-client-renegotiation=secure | ssl-client-session-state-max=1000 | ssl-client-session-state-timeout=30 |
    ssl-client-session-state-type=both | ssl-dh-bits=2048 | ssl-hpkp=disable | ssl-hpkp-age=5184000 |
    ssl-hpkp-include-subdomains=disable | ssl-hsts=disable | ssl-hsts-age=5184000 | ssl-hsts-include-subdomains=disable |
    ssl-http-location-conversion=disable | ssl-http-match-host=enable | ssl-max-version=tls-1.3 |
    ssl-min-version=tls-1.1 | ssl-mode=half | ssl-pfs=require | ssl-send-empty-frags=enable |
    ssl-server-algorithm=client | ssl-server-max-version=client | ssl-server-min-version=client |
    ssl-server-renegotiation=enable | ssl-server-session-state-max=100 | ssl-server-session-state-timeout=60 |
    ssl-server-session-state-type=both | status=enable | type=static-nat | uuid=00000000-0000-0000-0000-000000000000 |
    weblogic-server=disable | websphere-server=disable |`)],
  ['firewall ippool', defaults('', 'permit-any-host=disable | nat64=disable')],
  ['router static', defaults('comment device dstaddr internet-service-custom sdwan-zone', `blackhole=disable | bfd=disable |
    distance=10 | dst=0.0.0.0 0.0.0.0 | dynamic-gateway=disable | gateway=0.0.0.0 | internet-service=0 | link-monitor-exempt=disable |
    preferred-source=0.0.0.0 | src=0.0.0.0 0.0.0.0 | status=enable | tag=0 | vrf=unspecified | weight=0 | seq-num=0`)],
  ['router static6', defaults('comment device dstaddr sdwan-zone', `blackhole=disable | bfd=disable | devindex=0 | distance=10 |
    dst=::/0 | dynamic-gateway=disable | gateway=:: | link-monitor-exempt=disable | status=enable | vrf=unspecified |
    weight=0 | seq-num=0`)],
  ['firewall address6', defaults(`
    comment country epg-name fqdn macaddr obj-id sdn sdn-tag template tenant ip value category tags`,
  `
    cache-ttl=0 | color=0 | end-ip=:: | fabric-object=disable | host=:: | host-type=any | ip6=::/0 | route-tag=0 |
    start-ip=:: | type=ipprefix | uuid=00000000-0000-0000-0000-000000000000 |`)],
  ['system interface', defaults(`
    ac-name aggregate alias allowaccess auth-cert auth-portal-addr description detectserver dhcp-client-identifier
    dhcp-relay-circuit-id dhcp-relay-interface dhcp-relay-ip eap-ca-cert eap-identity eap-method eap-password
    eap-user-cert egress-shaping-profile fail-alert-interfaces ike-saml-server ingress-shaping-profile interface
    lldp-network-policy member mirroring-direction mirroring-port password pptp-password pptp-user redundant-interface
    replacemsg-override-group security-8021x-master security-exempt-list security-external-logout security-external-web
    security-groups security-redirect-url service-name switch switch-controller-dynamic switch-controller-nac
    switch-controller-traffic-policy username vdom wifi-key wifi-passphrase wifi-radius-server wifi-usergroup`,
  `
    aggregate-type=physical | algorithm=L4 | ap-discover=enable | arpforward=enable | atm-protocol=none |
    auth-type=auto | auto-auth-extension-device=disable | bandwidth-measure-time=0 | bfd=global |
    bfd-desired-min-tx=250 | bfd-detect-mult=3 | bfd-required-min-rx=250 | broadcast-forward=disable |
    cli-conn-status=0 | color=0 | dedicated-to=none | default-purdue-level=3 | defaultgw=enable | detected-peer-mtu=0 |
    detectprotocol=ping | device-identification=disable | device-user-identification=enable | devindex=0 |
    dhcp-broadcast-flag=enable | dhcp-relay-agent-option=enable | dhcp-relay-allow-no-end-option=disable |
    dhcp-relay-interface-select-method=auto | dhcp-relay-link-selection=0.0.0.0 | dhcp-relay-request-all-server=disable |
    dhcp-relay-service=disable | dhcp-relay-source-ip=0.0.0.0 | dhcp-relay-type=regular | dhcp-renew-time=0 |
    dhcp-smart-relay=disable | disc-retry-timeout=1 | distance=5 | dns-server-override=enable |
    dns-server-protocol=cleartext | drop-fragment=disable | drop-overlapped-fragment=disable | eap-supplicant=disable |
    egress-cos=disable | estimated-downstream-bandwidth=0 | estimated-upstream-bandwidth=0 | explicit-ftp-proxy=disable |
    explicit-web-proxy=disable | external=disable | fail-action-on-extender=soft-restart | fail-alert-method=link-down |
    fail-detect=disable | fail-detect-option=link-down | fortilink=disable | fortilink-backup-link=0 |
    fortilink-neighbor-detect=fortilink | fortilink-split-interface=enable | forward-domain=0 |
    forward-error-correction=none | gateway-address=0.0.0.0 | gwaddr=0.0.0.0 | gwdetect=disable | ha-priority=1 |
    icmp-accept-redirect=enable | icmp-send-redirect=enable | ident-accept=disable | idle-timeout=0 | inbandwidth=0 |
    ingress-cos=disable | ingress-spillover-threshold=0 | interconnect-profile=default | internal=0 |
    ip=0.0.0.0 0.0.0.0 | ip-managed-by-fortiipam=inherit-global | ipmac=disable | ips-sniffer-mode=disable |
    ipunnumbered=0.0.0.0 | l2forward=disable | l2tp-client=disable | lacp-ha-secondary=enable | lacp-mode=active |
    lacp-speed=slow | lcp-echo-interval=5 | lcp-max-echo-fails=3 | link-up-delay=50 | lldp-reception=vdom |
    lldp-transmission=vdom | macaddr=00:00:00:00:00:00 | managed-subnetwork-size=256 | management-ip=0.0.0.0 0.0.0.0 |
    measured-downstream-bandwidth=0 | measured-upstream-bandwidth=0 | min-links=1 | min-links-down=operational |
    mode=static | monitor-bandwidth=disable | mtu=1500 | mtu-override=disable | mux-type=llc-encaps |
    ndiscforward=enable | netbios-forward=disable | netflow-sampler=disable | np-qos-profile=0 | outbandwidth=0 |
    padt-retry-timeout=1 | phy-mode=vdsl | ping-serv-status=0 | poe=enable | polling-interval=20 |
    port-mirroring=disable | pppoe-unnumbered-negotiate=enable | pptp-auth-type=auto | pptp-client=disable |
    pptp-server-ip=0.0.0.0 | pptp-timeout=0 | preserve-session-route=disable | priority=1 | priority-override=enable |
    proxy-captive-portal=disable | pvc-atm-qos=ubr | pvc-chan=0 | pvc-crc=2 | pvc-pcr=0 | pvc-scr=0 | pvc-vlan-id=7 |
    pvc-vlan-rx-id=7 | pvc-vlan-rx-op=pass-through | pvc-vlan-tx-id=7 | pvc-vlan-tx-op=remove | reachable-time=30000 |
    remote-ip=0.0.0.0 0.0.0.0 | retransmission=enable | ring-rx=0 | ring-tx=0 | role=undefined | sample-direction=both |
    sample-rate=2000 | secondary-IP=disable | security-8021x-dynamic-vlan-id=0 | security-8021x-member-mode=switch |
    security-8021x-mode=default | security-mac-auth-bypass=disable | security-mode=none | sflow-sampler=disable |
    sfp-dsl=disable | sfp-dsl-adsl-fallback=disable | sfp-dsl-autodetect=enable | sfp-dsl-mac=00:00:00:00:00:00 |
    snmp-index=0 | speed=auto | spillover-threshold=0 | src-check=enable | status=up | stp=disable | stp-edge=disable |
    stp-ha-secondary=priority-adjust | stpforward=disable | stpforward-mode=rpl-all-ext-id | subst=disable |
    substitute-dst-mac=00:00:00:00:00:00 | sw-algorithm=default | swc-first-create=0 | swc-vlan=0 |
    switch-controller-access-vlan=disable | switch-controller-arp-inspection=disable |
    switch-controller-dhcp-snooping=disable | switch-controller-dhcp-snooping-option82=disable |
    switch-controller-dhcp-snooping-verify-mac=disable | switch-controller-feature=none |
    switch-controller-igmp-snooping=disable | switch-controller-igmp-snooping-fast-leave=disable |
    switch-controller-igmp-snooping-proxy=disable | switch-controller-iot-scanning=disable |
    switch-controller-learning-limit=0 | switch-controller-mgmt-vlan=4094 | switch-controller-netflow-collect=disable |
    switch-controller-offload=disable | switch-controller-offload-gw=disable | switch-controller-offload-ip=0.0.0.0 |
    switch-controller-rspan-mode=disable | switch-controller-source-ip=outbound | system-id=00:00:00:00:00:00 |
    system-id-type=auto | tc-mode=ptm | tcp-mss=0 | trunk=disable | trust-ip-1=0.0.0.0 0.0.0.0 |
    trust-ip-2=0.0.0.0 0.0.0.0 | trust-ip-3=0.0.0.0 0.0.0.0 | trust-ip6-1=::/0 | trust-ip6-2=::/0 | trust-ip6-3=::/0 |
    type=vlan | vci=35 | vectoring=enable | vindex=0 | vlan-protocol=8021q | vlanforward=disable | vlanid=0 | vpi=0 |
    vrf=0 | vrrp-virtual-mac=disable | wccp=disable | weight=0 | wifi-5g-threshold=-78 | wifi-acl=deny |
    wifi-ap-band=any | wifi-auth=PSK | wifi-auto-connect=enable | wifi-auto-save=disable | wifi-broadcast-ssid=enable |
    wifi-dns-server1=0.0.0.0 | wifi-dns-server2=0.0.0.0 | wifi-encrypt=AES | wifi-fragment-threshold=2346 |
    wifi-gateway=0.0.0.0 | wifi-keyindex=1 | wifi-mac-filter=disable | wifi-rts-threshold=2346 |
    wifi-security=wpa-personal | wifi-ssid=fortinet | wins-ip=0.0.0.0 |`)],
  ['system interface ipv6', defaults(`
    nd-cert nd-cga-modifier ip6-allowaccess ip6-upstream-interface dhcp6-relay-ip dhcp6-relay-interface-id
    dhcp6-client-options`,
  `
    ip6-mode=static | nd-mode=basic | nd-security-level=0 | nd-timestamp-delta=300 | nd-timestamp-fuzz=1 |
    ip6-dns-server-override=enable | ip6-address=::/0 | ip6-send-adv=disable | icmp6-send-redirect=enable |
    ip6-manage-flag=disable | ip6-other-flag=disable | ip6-max-interval=600 | ip6-min-interval=198 | ip6-link-mtu=0 |
    ra-send-mtu=enable | ip6-reachable-time=0 | ip6-retrans-time=0 | ip6-default-life=1800 | ip6-hop-limit=0 |
    autoconf=disable | unique-autoconf-addr=disable | interface-identifier=:: | ip6-prefix-mode=dhcp6 |
    ip6-delegated-prefix-iaid=0 | ip6-subnet=::/0 | dhcp6-relay-service=disable | dhcp6-relay-type=regular |
    dhcp6-relay-source-interface=disable | dhcp6-relay-source-ip=:: | dhcp6-prefix-delegation=disable |
    dhcp6-information-request=disable | cli-conn6-status=0 | vrrp-virtual-mac6=disable | vrip6_link_local=:: |`)],
  ['system settings', defaults(`
    comments device dhcp-proxy-interface dhcp-server-ip dhcp6-server-ip lan-extension-controller-addr manageip`,
  `
    allow-linkdown-path=disable | allow-subnet-overlap=disable | application-bandwidth-tracking=disable |
    asymroute=disable | asymroute-icmp=disable | asymroute6=disable | asymroute6-icmp=disable |
    auxiliary-session=disable | bfd=disable | bfd-desired-min-tx=250 | bfd-detect-mult=3 |
    bfd-dont-enforce-src-port=disable | bfd-required-min-rx=250 | block-land-attack=disable | central-nat=disable |
    default-app-port-as-service=enable | default-policy-expiry-days=30 | default-voip-alg-mode=proxy-based |
    deny-tcp-with-icmp=disable | detect-unknown-esp=enable | dhcp-proxy=disable |
    dhcp-proxy-interface-select-method=auto | discovered-device-timeout=28 | dyn-addr-session-check=disable |
    ecmp-max-paths=255 | email-portal-check-dns=enable | ext-resource-session-check=disable |
    firewall-session-dirty=check-all | fqdn-session-check=disable | fw-session-hairpin=disable | gateway=0.0.0.0 |
    gateway6=:: | h323-direct-model=disable | http-external-dest=fortiweb | ike-dn-format=with-space |
    ike-policy-route=disable | ike-port=500 | ike-quick-crash-detect=disable | ike-session-resume=disable |
    ike-tcp-port=4500 | internet-service-app-ctrl-size=32768 | internet-service-database-cache=disable |
    ip=0.0.0.0 0.0.0.0 | ip6=::/0 | link-down-access=enable | lldp-reception=global | lldp-transmission=global |
    location-id=0.0.0.0 | mac-ttl=300 | manageip6=::/0 | multicast-forward=enable | multicast-skip-policy=disable |
    multicast-ttl-notchange=disable | nat46-force-ipv4-packet-forwarding=disable |
    nat46-generate-ipv6-fragment-header=disable | nat64-force-ipv6-packet-forwarding=enable | ngfw-mode=profile-based |
    opmode=nat | policy-offload-level=disable | prp-trailer-action=disable | sccp-port=2000 |
    sctp-session-without-init=disable | ses-denied-traffic=disable | sip-expectation=disable | sip-nat-trace=enable |
    sip-ssl-port=5061 | sip-tcp-port=5060 | sip-udp-port=5060 | snat-hairpin-traffic=enable | status=enable |
    strict-src-check=disable | tcp-session-without-syn=disable | utf8-spam-tagging=enable |
    v4-ecmp-mode=source-ip-based | vdom-type=traffic | vpn-stats-log=ipsec pptp l2tp ssl | vpn-stats-period=600 |
    wccp-cache-engine=disable |`)],
]);
// FortiOS writes an unset address as 0.0.0.0; the reference gives this one as empty.
DEFAULTS.get('firewall service custom').set('iprange', '0.0.0.0');

/** Forget statements that only say what their absence says. The text stays in the block for its key. */
function dropDefaults(path, section) {
  const drop = (name, node) => {
    const table = DEFAULTS.get(name);
    for (const [key, prop] of table ? node.props : []) {
      const written = prop.values.join(' ');
      if (table.get(key) !== written && !(written === '' && table.has(key))) continue;
      // An address range needs both ends written.
      if ((key === 'start-ip' || key === 'end-ip') && value(node, 'type') === 'iprange') continue;
      node.props.delete(key);
    }
  };
  if (path === 'system settings') return drop(path, section);
  for (const node of section.entries.values()) {
    drop(path, node);
    if (path === 'system interface' && node.children.has('ipv6')) drop('system interface ipv6', node.children.get('ipv6'));
  }
}

// Secrets decide nothing about a packet, and a uuid differs on every device.
const UNKEYED = /^set (password|passwd|psksecret|private-key|secret|uuid)\b/;

// ---- statements in a policy ----

const POLICY_USED = words(`name uuid status srcintf dstintf srcaddr dstaddr srcaddr6 dstaddr6 action schedule service
  srcaddr-negate dstaddr-negate srcaddr6-negate dstaddr6-negate service-negate nat ippool poolname poolname6 fixedport
  match-vip match-vip-only groups users fsso-groups application internet-service internet-service-name internet-service-id
  internet-service-src internet-service-src-name internet-service-src-id`);

// Inspection, logging, QoS, hardware offload and replies: none of these decide what happens to a first packet.
const POLICY_NO_EFFECT = words(`comments global-label logtraffic logtraffic-start log-unmatched-traffic custom-log-fields
  send-deny-packet utm-status inspection-mode profile-type profile-group profile-protocol-options ssl-ssh-profile av-profile
  webfilter-profile ips-sensor application-list dnsfilter-profile emailfilter-profile spamfilter-profile dlp-sensor dlp-profile
  file-filter-profile voip-profile ips-voip-filter sctp-filter-profile waf-profile icap-profile cifs-profile videofilter-profile
  virtual-patch-profile diffserv-forward diffserv-reverse diffservcode-forward diffservcode-rev tcp-mss-sender tcp-mss-receiver
  traffic-shaper traffic-shaper-reverse per-ip-shaper session-ttl vlan-cos-fwd vlan-cos-rev capture-packet auto-asic-offload
  np-acceleration delay-tcp-npu-session timeout-send-rst anti-replay block-notification replacemsg-override-group wanopt
  webcache webcache-https passive-wan-health-measurement`);

const PROFILES = ['av-profile', 'webfilter-profile', 'ips-sensor', 'application-list', 'dnsfilter-profile', 'emailfilter-profile',
  'dlp-sensor', 'dlp-profile', 'file-filter-profile', 'waf-profile', 'videofilter-profile', 'profile-group'];

// Sections that are lists of entries and change what happens to a packet.
const TABLES = /^(router (static6?|policy6?)|system (interface|zone)|vpn ipsec phase1-interface|firewall (address6?|addrgrp6?|vip6?|vipgrp6?|ippool6?|policy|central-snat-map|service (custom|group)|schedule (recurring|onetime|group)))$/;

// ---- reader ----

/**
 * Read a FortiGate config (full or backup export, or "show").
 * context: the VDOM to read when the config holds several.
 * @returns {import('../model.js').Firewall}
 */
export function readFortigate(text, { context } = {}) {
  const tree = parseTree(String(text));
  const global = tree.children.get('global') ?? newNode(1);
  const vdoms = tree.children.get('vdom')?.entries ?? new Map();
  const withContent = [...vdoms].filter(([, node]) => node.children.size).map(([name]) => name);
  if (context && vdoms.size && !vdoms.has(context)) throw new ReaderError(`There is no VDOM named ${context}.`, [...vdoms.keys()]);
  if (!context && withContent.length > 1) throw new ReaderError('This config holds several VDOMs. Choose one.', withContent);
  const vdomName = context ?? withContent[0];
  const vdom = vdoms.get(vdomName);

  const sections = new Map();
  for (const node of [tree, global, vdom]) {
    for (const [name, child] of node?.children ?? []) if (name !== 'vdom' && name !== 'global') sections.set(name, child);
  }
  if (!sections.has('system interface') || !sections.has('firewall policy')) {
    throw new ReaderError('This FortiGate config is not complete: it needs "config system interface" and "config firewall policy".');
  }
  for (const [path, node] of sections) dropDefaults(path, node);
  const entries = (name) => sections.get(name)?.entries ?? new Map();
  const section = (name) => sections.get(name) ?? newNode(1);

  const settings = section('system settings');
  if (value(settings, 'opmode', 'nat') === 'transparent') throw new ReaderError('This FortiGate runs in transparent mode, which samewall does not compare.');
  if (value(settings, 'ngfw-mode', 'profile-based') === 'policy-based' || entries('firewall security-policy').size) {
    throw new ReaderError('This FortiGate runs in policy-based NGFW mode, which samewall does not compare.');
  }
  const central = value(settings, 'central-nat', 'disable') === 'enable';

  const firewall = newFirewall('fortigate');
  firewall.name = value(section('system global'), 'hostname');
  /** A shared key: the statement, the whole block it sits in, and everything they name. */
  const keyOf = (path, lines) => `fortigate:${path}:${expand(lines)}`;
  const notUnderstood = (statement, scope, path, block) => {
    firewall.notUnderstood.push({ ...unreadEntry(statement, keyOf(path, [statement.text, ...(block?.body ?? [])]), `${path}: `), scope });
  };
  const notCompared = (what, lines) => firewall.notCompared.push({ what, lines });

  // Text of every named object, so a key changes when anything it names changes. Secrets stay out.
  const definitions = new Map();
  for (const [path, node] of sections) {
    if (path === 'firewall policy') continue;
    for (const [id, entry] of node.entries) {
      if (!definitions.has(id)) definitions.set(id, []);
      definitions.get(id).push({ path, body: entry.body.filter((line) => !UNKEYED.test(line)) });
    }
  }
  const namesIn = (lines) => lines.flatMap((line) => [...line.matchAll(/"((?:[^"\\]|\\.)*)"|([^\s"]+)/g)].map((match) => match[1]?.replace(/\\(.)/g, '$1') ?? match[2]));
  /** The lines, followed by the definition of everything they name, all the way down. */
  const expand = (lines) => {
    const seen = new Set();
    const found = [];
    const queue = namesIn(lines);
    while (queue.length) {
      const name = queue.pop();
      if (seen.has(name)) continue;
      seen.add(name);
      for (const { path, body } of definitions.get(name) ?? []) {
        found.push(`${path} ${name}: ${body.join('; ')}`);
        queue.push(...namesIn(body));
      }
    }
    return `${lines.filter((line) => !UNKEYED.test(line)).join('; ')} | ${found.sort().join(' | ')}`;
  };

  // The release, from the header: several defaults depend on it.
  const version = /^#config-version=[^-\n]+-(\d+)\.(\d+)\.(\d+)/m.exec(String(text).replace(/^\uFEFF/, ''));
  const release = version ? version.slice(1).join('.') : '';

  // ---- links ----

  const links = new Map();
  const dynamicWhy = [];
  const learnedFrom = []; // {lines} for what learns routes outside the router sections
  let byLease = false;
  const INTERFACE_KEYS = words(`vdom mode ip type interface vlanid vlan-protocol member alias description comment role status snmp-index
    allowaccess device-identification device-user-identification lldp-reception lldp-transmission lldp-network-policy monitor-bandwidth
    inbandwidth outbandwidth estimated-upstream-bandwidth estimated-downstream-bandwidth measured-upstream-bandwidth
    measured-downstream-bandwidth mtu mtu-override tcp-mss speed macaddr secondary-IP fortilink fortilink-split-interface
    lacp-mode lacp-speed min-links algorithm distance priority defaultgw dns-server-override dns-server-protocol color
    dhcp-relay-service dhcp-relay-ip dhcp-relay-type dhcp-relay-agent-option egress-shaping-profile ingress-shaping-profile
    netflow-sampler sflow-sampler sample-rate sample-direction polling-interval ident-accept username password arpforward
    managed-subnetwork-size remote-ip weight spillover-threshold ingress-spillover-threshold stp stpforward mediatype trust-ip-1 trust-ip-2 trust-ip-3
    preserve-session-route auto-auth-extension-device external fail-detect fail-alert-method vrf security-mode
    switch-controller-access-vlan switch-controller-traffic-policy switch-controller-igmp-snooping switch-controller-dhcp-snooping
    switch-controller-arp-inspection switch-controller-feature`);
  const IPV6_KEYS = words(`ip6-address ip6-allowaccess ip6-mode ip6-send-adv ip6-manage-flag ip6-other-flag ip6-max-interval
    ip6-min-interval ip6-default-life ip6-reachable-time ip6-retrans-time ip6-hop-limit ip6-link-mtu dhcp6-relay-service
    dhcp6-relay-ip dhcp6-relay-type dhcp6-information-request autoconf unique-autoconf-addr ip6-dns-server-override`);
  const addLink = (name, node, kind) => links.set(name, { name, zone: null, kind, addresses: [], dynamicAddress: false, enabled: true, lines: span(node) });

  const managementLines = []; // lines that open an interface to management traffic
  for (const [name, node] of entries('system interface')) {
    if (vdoms.size && value(node, 'vdom', 'root') !== vdomName) continue;
    addLink(name, node, value(node, 'type') === 'tunnel' ? 'tunnel' : 'port');
    const link = links.get(name);
    const parent = entries('system interface').get(value(node, 'interface'));
    link.enabled = value(node, 'status', 'up') !== 'down' && !(node.props.has('vlanid') && parent && value(parent, 'status', 'up') === 'down');
    const address = (parts, statement) => {
      const prefix = prefixOf(parts);
      if (!prefix) notUnderstood(statement, 'links', `interface ${name}`, node);
      else if (prefix.value !== 0n) link.addresses.push(prefix);
    };
    const mode = value(node, 'mode', 'static');
    if (mode !== 'static') link.dynamicAddress = true;
    else if (node.props.has('ip')) address(values(node, 'ip'), node.props.get('ip'));
    if (value(node, 'secondary-IP', 'disable') === 'enable') {
      for (const each of node.children.get('secondaryip')?.entries.values() ?? []) {
        if (each.props.has('ip')) address(values(each, 'ip'), each.props.get('ip'));
      }
    }
    const ipv6 = node.children.get('ipv6');
    for (const [block, key] of [[node, 'allowaccess'], [ipv6, 'ip6-allowaccess']]) {
      if (block && values(block, key).some((each) => each !== '')) managementLines.push(block.props.get(key).line);
    }
    let dynamic6 = false;
    if (ipv6) {
      if (ipv6.props.has('ip6-address')) address(values(ipv6, 'ip6-address'), ipv6.props.get('ip6-address'));
      for (const prefix of ipv6.children.get('ip6-extra-addr')?.entries.keys() ?? []) address([prefix], { line: ipv6.line, text: prefix, shown: 'ip6-extra-addr …' });
      dynamic6 = value(ipv6, 'ip6-mode', 'static') !== 'static' || value(ipv6, 'autoconf', 'disable') === 'enable';
      if (dynamic6) Object.assign(link, { dynamicAddress: true, dynamic6 });
      for (const each of strangers(ipv6, IPV6_KEYS, ['ip6-extra-addr', 'ip6-prefix-list', 'ip6-delegated-prefix-list'])) notUnderstood(each, 'links', `interface ${name}`, node);
    }
    if (link.enabled && (dynamic6 || (mode !== 'static' && value(node, 'defaultgw', 'enable') === 'enable'))) {
      dynamicWhy.push(`${name} gets its default route by DHCP or PPPoE`);
      byLease = true;
      learnedFrom.push({ lines: span(node) });
    }
    for (const each of strangers(node, INTERFACE_KEYS, ['ipv6', 'secondaryip', 'client-options', 'tagging'])) notUnderstood(each, 'links', `interface ${name}`, node);
    if (value(node, 'vrf', '0') !== '0') notUnderstood(node.props.get('vrf'), 'routes', `interface ${name}`, node);
    if (value(node, 'security-mode', 'none') !== 'none') notUnderstood(node.props.get('security-mode'), 'policy', `interface ${name}`, node);
    if (node.props.has('remote-ip') && link.enabled) {
      const prefix = prefixOf(values(node, 'remote-ip'));
      if (prefix && prefix.value !== 0n) firewall.routes.push({ family: prefix.family, prefix, out: name, nextHop: null, preference: 0, lines: [node.props.get('remote-ip').line] });
    }
  }
  if (managementLines.length) firewall.notCompared.push({ what: 'traffic to the firewall itself (allowaccess)', lines: managementLines });
  for (const [name, node] of entries('vpn ipsec phase1-interface')) {
    if (!links.has(name)) addLink(name, node, 'tunnel');
    links.get(name).kind = 'tunnel';
    const adds = value(node, 'type', 'static') === 'dynamic' && value(node, 'add-route', 'enable') === 'enable';
    const takes = value(node, 'mode-cfg', 'disable') === 'enable';
    if (adds) dynamicWhy.push(`dial-up tunnel ${name} adds routes`);
    if (takes) dynamicWhy.push(`tunnel ${name} takes its settings from the peer`);
    if (adds || takes) learnedFrom.push({ lines: span(node) });
  }
  for (const path of ['system virtual-wire-pair']) {
    for (const [name, node] of entries(path)) notUnderstood({ line: node.line, text: `${path} ${name}`, shown: `${path} ${name}` }, 'links', path, node);
  }

  // Whether IPv6 arriving on an interface with no IPv6 set up is forwarded is not documented.
  for (const link of links.values()) {
    if (!link.dynamic6 && !link.addresses.some((each) => each.family === 6)) link.carries = { 6: null };
    delete link.dynamic6;
  }
  // The port and VLAN each link hangs on, for the comparison to hold against the other side.
  const interfaces_ = entries('system interface');
  const phase1s = entries('vpn ipsec phase1-interface');
  const plain = (lines) => lines.filter((line) => !/^set (description|comments?|alias) /.test(line) && !UNKEYED.test(line));
  const managed = [...sections].filter(([path]) => path.startsWith('switch-controller ')).map(([path, node]) => [path, plain(node.body)]);
  const attachment = (name) => {
    const used = new Set();
    const wire = (each, seen) => {
      const node = interfaces_.get(each);
      const phase1 = phase1s.get(each);
      for (const block of [node, phase1]) if (block) for (const line of span(block)) used.add(line);
      if (seen.has(each) || (!node && !phase1)) return { port: each };
      const next = new Set(seen).add(each);
      const state = value(node ?? phase1, 'status', 'up');
      const extra = ['system vxlan', 'system gre-tunnel'].flatMap((path) => plain(entries(path).get(each)?.body ?? []));
      if (phase1 || value(node, 'type') === 'tunnel') {
        const peer = ['remote-gw', 'remote-gw6', 'remotegw-ddns'].map((key) => (phase1 ? values(phase1, key).join(' ') : ''));
        const on = value(phase1 ?? node, 'interface') || value(node ?? phase1, 'interface');
        return { state, peer, extra, on: on ? wire(on, next) : null };
      }
      const filters = ['switch-controller-access-vlan', 'switch-controller-dhcp-snooping', 'switch-controller-arp-inspection', 'switch-controller-feature']
        .map((key) => value(node, key));
      if (node.props.has('vlanid')) {
        const parent = value(node, 'interface');
        const fortilink = value(interfaces_.get(parent) ?? node, 'fortilink') === 'enable';
        return { state, vlan: value(node, 'vlanid'), protocol: value(node, 'vlan-protocol', '8021q'), filters, switches: fortilink ? managed : [], on: wire(parent, next) };
      }
      const groups = ['system switch-interface', 'system virtual-switch'].map((path) => entries(path).get(each)).filter(Boolean);
      const members = [...new Set([...values(node, 'member'), ...groups.flatMap((group) => [...values(group, 'member'), ...(group.children.get('port')?.entries.keys() ?? [])])])].sort();
      const type = value(node, 'type', 'physical');
      if (!members.length && !groups.length && !['aggregate', 'redundant', 'switch', 'hard-switch'].includes(type)) return { state, port: each, extra };
      return {
        state, type, filters, lacp: [value(node, 'lacp-mode'), value(node, 'min-links')],
        members: members.length ? members.map((member) => wire(member, next)) : each,
        groups: groups.map((group) => plain(group.body)),
      };
    };
    const hangs = wire(name, new Set());
    const node = interfaces_.get(name);
    const vlan = node?.props.has('vlanid') && !interfaces_.get(value(node, 'interface'))?.props.has('vlanid')
      && value(node, 'vlan-protocol', '8021q') === '8021q' ? Number(value(node, 'vlanid')) : NaN;
    return { key: `fortigate:${JSON.stringify(hangs)}`, vlan: Number.isInteger(vlan) ? vlan : null, lines: [...used].sort((a, b) => a - b) };
  };
  for (const link of links.values()) link.attachment = attachment(link.name);
  firewall.links = [...links.values()];

  // ---- zones and SD-WAN ----

  const zones = new Map();
  const intrazone = [];
  for (const [name, node] of entries('system zone')) {
    const members = values(node, 'interface');
    const bad = strangers(node, words('interface intrazone description'), ['tagging']);
    for (const member of members) if (!links.has(member)) bad.push(node.props.get('interface'));
    // Listed even when no policy names the zone: its intrazone setting acts on its own.
    for (const each of bad) notUnderstood(each, 'policy', `zone ${name}`, node);
    const known = members.filter((member) => links.has(member));
    for (const member of known) links.get(member).zone = name;
    zones.set(name, { members: known, bad });
    if (value(node, 'intrazone', 'deny') === 'allow' && known.length) intrazone.push({ in: known, out: known, action: 'permit' });
    else if (!['deny', 'allow'].includes(value(node, 'intrazone', 'deny'))) notUnderstood(node.props.get('intrazone'), 'policy', `zone ${name}`, node);
  }

  const steering = [];
  const steer = (why, node, path, more = []) => steering.push({ why, text: keyOf(path, [...node.body, ...more]), lines: span(node) });
  for (const path of ['system sdwan', 'system virtual-wan-link']) {
    const node = section(path);
    if (value(node, 'status', 'disable') !== 'enable') continue;
    // Member choice can depend on the bandwidth written on the interface.
    const rates = [...entries('system interface')].flatMap(([name, each]) => each.body
      .filter((line) => /^set [\w-]*bandwidth /.test(line)).map((line) => `${name} ${line}`));
    steer('SD-WAN chooses the outgoing link', node, path, rates);
    const members = [...(node.children.get('members')?.entries.values() ?? [])];
    const zoneNames = new Set(['virtual-wan-link', ...(node.children.get('zone')?.entries.keys() ?? [])]);
    for (const zone of zoneNames) {
      const inZone = members.filter((each) => value(each, 'zone', 'virtual-wan-link') === zone && links.has(value(each, 'interface')));
      const names = inZone.map((each) => value(each, 'interface'));
      if (names.length) zones.set(zone, { members: names, bad: [] });
    }
  }
  for (const path of ['router policy', 'router policy6', 'firewall identity-based-route']) {
    for (const node of entries(path).values()) if (value(node, 'status', 'enable') === 'enable') steer('policy routing overrides the route table', node, path);
  }
  const bgp = section('router bgp');
  if (value(bgp, 'as', '0') !== '0') dynamicWhy.push('BGP is configured');
  for (const [path, children] of [['router ospf', ['area', 'network', 'ospf-interface']], ['router ospf6', ['area', 'ospf6-interface']],
    ['router rip', ['network', 'interface']], ['router ripng', ['interface', 'network']], ['router isis', ['isis-net', 'isis-interface']]]) {
    if (children.some((child) => section(path).children.get(child)?.entries.size)) dynamicWhy.push(`${path.split(' ')[1].toUpperCase()} is configured`);
  }
  firewall.learnsRoutes = { yes: dynamicWhy.length > 0, why: dynamicWhy.join('; '), key: '', lines: [], byLease };
  if (dynamicWhy.length) {
    const protocols = [...sections].filter(([path]) => /^router (?!static|policy)/.test(path));
    // Far too many things can change what is learned to list them: the key is the whole config but what surely cannot.
    const without = /^(firewall (policy6?|central-snat-map|ippool6?|vip6?|vipgrp6?|address6?|address6-template|addrgrp6?|multicast-address6?|internet-service[\w-]*|service (custom|group|category)|schedule (onetime|recurring|group)|ssl-ssh-profile|profile-protocol-options|profile-group|shaper [\w-]+|shaping-policy|shaping-profile)$|(antivirus|ips|webfilter|application|dnsfilter|emailfilter|file-filter|videofilter|waf|voip|dlp|log|user) |system (admin|accprofile|api-user|sso-admin)$)/;
    const decides = (path) => (line) => !/^set (description|comments?|alias) /.test(line) && !(path === 'system global' && line.startsWith('set hostname '));
    const kept = [...sections].filter(([path]) => !without.test(path)).sort(([one], [other]) => (one < other ? -1 : 1))
      // An export may write an encrypted value anew, so its text says nothing.
      .map(([path, node]) => [path, node.body.filter(decides(path)).map((line) => line.replace(/\bENC \S+/g, 'ENC'))])
      .filter(([, body]) => body.some((line) => line !== 'end' && line !== 'next'));
    // An object that a remaining line names, such as an address in a static route, comes back.
    const named = new Set();
    const queue = namesIn(kept.flatMap(([, body]) => body));
    const back = [];
    while (queue.length) {
      const name = queue.pop();
      if (named.has(name) || /^\d+$/.test(name)) continue;
      named.add(name);
      for (const { path, body } of definitions.get(name) ?? []) {
        if (!without.test(path)) continue;
        back.push([path, name, body.filter(decides(path))]);
        queue.push(...namesIn(back.at(-1)[2]));
      }
    }
    const secret = protocols.filter(([, node]) => node.body.some((line) => UNKEYED.test(line)));
    if (secret.length) notCompared('passwords and keys of routing protocols', secret.flatMap(([, node]) => span(node)));
    firewall.learnsRoutes.key = `fortigate:${JSON.stringify([kept, back.map((each) => JSON.stringify(each)).sort()])}`;
    const all = [...protocols.map(([, node]) => ({ lines: span(node) })), ...learnedFrom];
    firewall.learnsRoutes.lines = [...new Set(all.flatMap((each) => each.lines))].sort((a, b) => a - b);
  }

  // ---- routes ----

  const ROUTE_KEYS = words(`dst gateway device distance priority status blackhole comment weight bfd link-monitor-exempt dynamic-gateway
    uuid vrf virtual-wan-link sdwan sdwan-zone`);
  /**
   * The priority of an IPv4 static route that does not write one: 0 in the 7.0.0 CLI reference, 1 in 7.0.12,
   * 7.2.0, 7.4.4 and 7.6.0. null: a release where the reference has not been read for it.
   */
  const unwrittenPriority = () => {
    const [major, minor, patch] = version ? version.slice(1).map(Number) : [];
    if (major !== 7) return null;
    if (minor === 0) return patch === 0 ? 0 : patch >= 12 ? 1 : null;
    return [2, 4, 6].includes(minor) ? 1 : null;
  };
  const tableRoutes = []; // {at, node, path, priorityUnknown}
  const weights = [];
  for (const [path, family] of [['router static', 4], ['router static6', 6]]) {
    for (const [id, node] of entries(path)) {
      if (value(node, 'status', 'enable') !== 'enable') continue;
      const bad = strangers(node, ROUTE_KEYS);
      for (const each of bad) notUnderstood(each, 'routes', `${path} ${id}`, node);
      const whole = { line: node.line, text: `${path} ${id}`, shown: `${path} ${id}` };
      // SD-WAN decides which member carries these, so they are part of the steering and not of the table.
      if (node.props.has('sdwan-zone') || value(node, 'virtual-wan-link') === 'enable' || value(node, 'sdwan') === 'enable') {
        steer('SD-WAN chooses the outgoing link', node, path, section('system sdwan').body);
        continue;
      }
      // A destination given as an object or an internet service is not one this route table can hold.
      if (value(node, 'vrf', '0') !== '0' || ['dstaddr', 'internet-service', 'internet-service-custom'].some((key) => node.props.has(key))) {
        notUnderstood(whole, 'routes', path, node);
        continue;
      }
      // The gateway comes from DHCP or PPP, not from the config.
      if (value(node, 'dynamic-gateway', 'disable') !== 'disable') notUnderstood(whole, 'routes', path, node);
      const prefix = node.props.has('dst') ? prefixOf(values(node, 'dst')) : { family, value: 0n, length: 0 };
      const distance = Number(value(node, 'distance', '10'));
      const assumed = family === 6 ? 1024 : unwrittenPriority();
      const priority = Number(value(node, 'priority', String(assumed ?? 1)));
      const gateway = parseIp(value(node, 'gateway'));
      const nextHop = gateway && gateway.value !== 0n ? gateway : null;
      const blackhole = value(node, 'blackhole', 'disable') === 'enable';
      let out = blackhole ? 'drop' : value(node, 'device');
      if (!out && nextHop) {
        out = [...links.values()].find((link) => link.addresses.some((each) => each.family === family
          && rangeOf(each).low <= nextHop.value && nextHop.value <= rangeOf(each).high))?.name ?? '';
      }
      if (!prefix || prefix.family !== family || !Number.isFinite(distance) || !Number.isFinite(priority) || (out !== 'drop' && !links.has(out))) {
        notUnderstood(whole, 'routes', path, node);
        continue;
      }
      if (out !== 'drop' && !links.get(out).enabled) continue;
      const hop = out === 'drop' || links.get(out).kind === 'tunnel' || !nextHop ? null : formatIp(nextHop);
      const route = { family, prefix, out, nextHop: hop, preference: distance * 65536 + priority, lines: span(node) };
      firewall.routes.push(route);
      const range = rangeOf(prefix);
      if (value(node, 'weight', '0') !== '0') weights.push(`${family} ${range.low}-${range.high} ${route.preference} ${out} ${hop} weight ${value(node, 'weight')}`);
      tableRoutes.push({ node, path, destination: `${family} ${range.low}-${range.high} ${distance}`, unknown: assumed === null && !node.props.has('priority') });
    }
  }
  // Which of two equally distant routes wins then depends on a default that is not known.
  for (const route of tableRoutes.filter((each) => each.unknown)) {
    const tied = tableRoutes.filter((each) => each !== route && each.destination === route.destination);
    if (!tied.length) continue;
    const text = `${route.path} without a priority, in FortiOS ${release || '(version not in the config)'}`;
    const key = keyOf(route.path, [text, ...route.node.body, ...tied.flatMap((each) => each.node.body)]);
    firewall.notUnderstood.push({ line: route.node.line, text, key, shared: release !== '', scope: 'routes' });
  }

  for (const name of links.keys()) {
    for (const key of ['weight', 'spillover-threshold', 'ingress-spillover-threshold']) {
      const each = entries('system interface').get(name);
      if (each && value(each, key, '0') !== '0') weights.push(`${name} ${key} ${value(each, key)}`);
    }
  }
  // How equal routes share traffic. shortcut: route order is left out, though it may pick the paths kept under ecmp-max-paths.
  firewall.tieKey = `fortigate:${JSON.stringify([value(settings, 'v4-ecmp-mode', 'source-ip-based'), value(settings, 'ecmp-max-paths', '255'), weights.sort()])}`;

  if (steering.length) {
    firewall.steersTraffic = {
      yes: true,
      why: [...new Set(steering.map((each) => each.why))].join('; '),
      key: steering.map((each) => each.text).join('\n'),
      lines: steering.flatMap((each) => each.lines),
    };
  }

  // ---- addresses ----

  const condition = (key, label, node, extra = {}) => ({ key, label, shared: true, assumption: false, ...extra, lines: span(node) });
  // real: true for some traffic and false for other, independently of the next condition.
  const fqdnCondition = (name, node) => condition(`fqdn:${name.toLowerCase().replace(/\.$/, '')}`, `FQDN ${name}`, node, { assumption: true, real: true });

  /** One address object: {ranges, conditions, bad}. */
  function addressObject(name, node, family) {
    const type = value(node, 'type', family === 4 ? 'ipmask' : 'ipprefix');
    const known = words('type uuid comment color visibility associated-interface allow-routing fabric-object cache-ttl global-object');
    const result = { ranges: [], conditions: [], bad: [] };
    const fields = ADDRESS_FIELDS.get(type);
    const broken = () => ({ ...result, bad: [{ line: node.line, text: `address: ${node.body.join('; ')}`, shown: `address ${name}` }] });
    if (!fields) return broken();
    for (const field of fields) known.add(field);
    result.bad = strangers(node, known, ['tagging']);
    const opaque = () => {
      const content = fields.map((field) => values(node, field).join(' ')).join(' ');
      const real = type === 'wildcard-fqdn' && content.trim() ? { real: true } : {};
      result.conditions.push(condition(`fortigate:${type}:${name}:${content}:${expand(node.body)}`, `${type} address ${name}`, node, real));
      return result;
    };
    if (type === 'ipmask' || type === 'ipprefix') {
      const field = fields[0];
      if (!node.props.has(field)) result.ranges.push(family === 4 ? ANY4 : ANY6);
      else {
        const prefix = prefixOf(values(node, field));
        if (prefix?.family === family) result.ranges.push(rangeOf(prefix));
        else if (family === 4 && parseIp(values(node, field)[1])) {
          result.conditions.push(condition(`fortigate:wildcard:${values(node, field).join(' ')}`, `wildcard address ${name}`, node));
        } else return broken();
      }
      return result;
    }
    if (type === 'iprange') {
      const range = rangeFrom(value(node, 'start-ip'), value(node, 'end-ip'), family);
      if (!range) return broken();
      result.ranges.push(range);
      return result;
    }
    if (type === 'fqdn') {
      if (!value(node, 'fqdn')) return broken();
      result.conditions.push(fqdnCondition(value(node, 'fqdn'), node));
      return result;
    }
    if (type === 'geography') {
      // "system geoip-override" redefines what a country holds.
      const overrides = section('system geoip-override').body;
      const key = `fortigate:geography:${value(node, 'country')}${overrides.length ? `:${expand(overrides)}` : ''}`;
      result.conditions.push(condition(key, `geography ${value(node, 'country')}`, node, value(node, 'country') ? { real: true } : {}));
      return result;
    }
    return opaque();
  }

  /** Resolve an address or address group name. */
  function address(name, family, statement, seen = new Set()) {
    const suffix = family === 4 ? '' : '6';
    const node = entries(`firewall address${suffix}`).get(name);
    if (node) return addressObject(name, node, family);
    const group = entries(`firewall addrgrp${suffix}`).get(name);
    if (!group) {
      if (name === 'all') return { ranges: [family === 4 ? ANY4 : ANY6], conditions: [], bad: [] };
      return { ranges: [], conditions: [], bad: [statement] };
    }
    if (seen.has(name)) return { ranges: [], conditions: [], bad: [statement] };
    const inside = new Set(seen).add(name);
    const merge = (names) => names.map((member) => address(member, family, statement, inside)).reduce((all, each) => ({
      ranges: [...all.ranges, ...each.ranges], conditions: [...all.conditions, ...each.conditions], bad: [...all.bad, ...each.bad],
    }), { ranges: [], conditions: [], bad: [] });
    const result = merge(values(group, 'member'));
    result.bad.push(...strangers(group, words('member type category uuid comment color visibility allow-routing fabric-object exclude exclude-member global-object'), ['tagging']));
    if (value(group, 'exclude', 'disable') === 'enable') {
      const holes = merge(values(group, 'exclude-member'));
      result.bad.push(...holes.bad);
      if (holes.conditions.length || result.conditions.length) result.bad.push(statement);
      else result.ranges = subtractRanges(result.ranges, holes.ranges);
    }
    return result;
  }

  // ---- services and schedules ----

  function service(name, statement, seen = new Set()) {
    const result = { terms: [], conditions: [], bad: [] };
    const node = entries('firewall service custom').get(name);
    if (node) {
      const terms = customTerms(node);
      const restricted = node.props.has('iprange') || node.props.has('fqdn');
      if (terms && !restricted) result.terms.push(...terms);
      else result.bad.push({ line: node.line, text: `service ${name}: ${node.body.join('; ')}`, shown: `service ${name}` });
      return result;
    }
    const group = entries('firewall service group').get(name);
    if (group) {
      if (seen.has(name)) return { ...result, bad: [statement] };
      const inside = new Set(seen).add(name);
      for (const member of values(group, 'member')) {
        const each = service(member, statement, inside);
        result.terms.push(...each.terms);
        result.conditions.push(...each.conditions);
        result.bad.push(...each.bad);
      }
      result.bad.push(...strangers(group, words('member uuid comment color proxy fabric-object global-object')));
      return result;
    }
    if (PREDEFINED.has(name)) return { ...result, terms: PREDEFINED.get(name) };
    if (PREDEFINED_UNLISTED.has(name)) result.conditions.push({ key: `fortigate:service:${name}`, label: `service ${name}`, shared: true, assumption: false, lines: [statement.line] });
    else result.bad.push(statement);
    return result;
  }

  function schedule(name, statement, seen = new Set()) {
    if (name === 'always' && !entries('firewall schedule recurring').has(name)) return { always: true, conditions: [], bad: [] };
    const broken = { always: false, conditions: [], bad: [statement] };
    const group = entries('firewall schedule group').get(name);
    if (group) {
      if (seen.has(name) || strangers(group, words('member color uuid fabric-object global-object')).length) return broken;
      const each = values(group, 'member').map((member) => schedule(member, statement, new Set(seen).add(name)));
      return { always: each.some((one) => one.always), conditions: each.flatMap((one) => one.conditions), bad: each.flatMap((one) => one.bad) };
    }
    const timed = (content, node, extra = {}) => ({ always: false, conditions: [condition(`schedule:${content}`, `schedule ${name}`, node, { assumption: true, ...extra })], bad: [] });
    const clock = (text) => (/^([01]\d|2[0-3]):[0-5]\d$/.test(text) ? text : null);
    const recurring = entries('firewall schedule recurring').get(name);
    if (recurring) {
      if (strangers(recurring, words('day start end color uuid fabric-object global-object')).length) return broken;
      const days = [...new Set(values(recurring, 'day'))].filter((day) => day !== 'none').sort();
      const start = clock(value(recurring, 'start', '00:00'));
      const end = clock(value(recurring, 'end', '00:00'));
      if (!start || !end || !days.length || !days.every((day) => WEEK.has(day))) return broken;
      // Equal times mean 24 hours; an end of 00:00 is the end of the day.
      if (days.length === 7 && start === end) return { always: true, conditions: [], bad: [] };
      const times = `${start}-${end === '00:00' ? '24:00' : end}`;
      return timed(days.length === 7 ? `daily=${times}` : `weekly ${days.map((day) => `${day}=${times}`).join(';')}`, recurring, { real: true });
    }
    const once = entries('firewall schedule onetime').get(name);
    if (once) {
      if (strangers(once, words('start end color uuid expiration-days fabric-object global-object')).length) return broken;
      // FortiOS writes "set start HH:MM yyyy/mm/dd".
      const moment = (key) => {
        const [time, date] = values(once, key);
        return clock(time) && /^\d{4}\/\d\d\/\d\d$/.test(date) ? `${date}@${time}` : null;
      };
      return moment('start') && moment('end') ? timed(`once=${moment('start')}-${moment('end')}`, once) : broken;
    }
    return broken;
  }

  // ---- virtual IPs ----

  const VIP_KEYS = words(`id uuid comment color type extip mappedip extintf portforward protocol extport mappedport 
    nat-source-vip src-filter srcintf-filter arp-reply gratuitous-arp-interval status global-object`);
  const vips = new Map();
  for (const [name, node] of entries('firewall vip')) {
    if (value(node, 'status', 'enable') !== 'enable') continue;
    const bad = strangers(node, VIP_KEYS);
    const whole = { line: node.line, text: `vip ${name}: ${node.body.join('; ')}`, shown: `vip ${name}` };
    const forward = value(node, 'portforward', 'disable') === 'enable';
    const ends = (text) => rangeFrom(text?.split('-')[0] ?? '', text?.split('-')[1] ?? '', 4);
    const outside = ends(value(node, 'extip'));
    const inside = values(node, 'mappedip').length === 1 ? ends(value(node, 'mappedip')) : null;
    const extintf = value(node, 'extintf', 'any');
    const usable = value(node, 'type', 'static-nat') === 'static-nat' && outside && inside && outside.low !== 0n
      && outside.high - outside.low === inside.high - inside.low && (extintf === 'any' || links.has(extintf));
    if (!usable) bad.push(whole);
    const rule = {
      name, lines: span(node), in: extintf === 'any' || !links.has(extintf) ? 'any' : [extintf], originalOut: 'any',
      match: { ...anyMatch(), families: [4], destination: { ranges: outside ? [outside] : [ANY4], conditions: [], negated: false } },
      family: 4, map: usable ? [{ low: outside.low, high: outside.high, toLow: inside.low }] : [], ports: [], forcesOut: null, unread: [],
    };
    if (forward) {
      const protocol = PORT_FORWARD_PROTOCOLS.get(value(node, 'protocol', 'tcp'));
      if (protocol === 1) rule.match.services = { terms: [anyProtocol(1)], conditions: [], negated: false };
      else {
        const single = values(node, 'extport').length <= 1 && values(node, 'mappedport').length <= 1;
        const from = protocol && single && portTerms(protocol, value(node, 'extport'))?.destinationPorts;
        const to = protocol && portTerms(protocol, value(node, 'mappedport', value(node, 'extport')))?.destinationPorts;
        if (from && to && from[1] - from[0] === to[1] - to[0]) {
          rule.match.services = { terms: [{ protocol, sourcePorts: null, destinationPorts: from, icmp: null }], conditions: [], negated: false };
          rule.ports = [{ low: BigInt(from[0]), high: BigInt(from[1]), toLow: BigInt(to[0]) }];
        } else bad.push(whole);
      }
    }
    if (node.props.has('src-filter')) {
      const ranges = values(node, 'src-filter').map((item) => {
        const prefix = parsePrefix(item);
        return prefix ? rangeOf(prefix) : ends(item);
      });
      if (ranges.every((range) => range?.family === 4)) rule.match.source = { ranges, conditions: [], negated: false };
      else bad.push(whole);
    }
    if (node.props.has('srcintf-filter')) {
      const only = values(node, 'srcintf-filter');
      if (only.every((each) => links.has(each))) rule.in = rule.in === 'any' ? only : rule.in.filter((each) => only.includes(each));
      else bad.push(whole);
    }
    const key = `fortigate:vip:${name}:${expand(node.body)}`;
    rule.unread = bad.map((each) => unreadEntry(each, key));
    vips.set(name, {
      rule, key, whole, extintf, inside, forward,
      natSourceVip: value(node, 'nat-source-vip', 'disable') === 'enable',
      filtered: node.props.has('src-filter') || node.props.has('srcintf-filter'),
    });
  }
  const expandVip = (name, seen = new Set()) => {
    if (vips.has(name)) return [name];
    const group = entries('firewall vipgrp').get(name);
    if (!group || seen.has(name)) return [];
    return values(group, 'member').flatMap((member) => expandVip(member, new Set(seen).add(name)));
  };
  const isVip = (name) => entries('firewall vip').has(name) || entries('firewall vipgrp').has(name);
  /** What a virtual IP group says that cannot be used: unknown statements and members that do not exist. */
  const vipProblems = (name, statement, seen = new Set()) => {
    if (entries('firewall vip').has(name)) return [];
    const group = entries('firewall vipgrp').get(name);
    if (!group || seen.has(name)) return [statement];
    return [...strangers(group, words('uuid interface member comment comments color')),
      ...values(group, 'member').flatMap((member) => vipProblems(member, statement, new Set(seen).add(name)))];
  };

  const policies = [...entries('firewall policy')].filter(([, node]) => value(node, 'status', 'enable') !== 'disable');
  // Without central NAT, a virtual IP translates only when an enabled policy uses it.
  const used = new Set(central ? vips.keys() : policies.flatMap(([, node]) => values(node, 'dstaddr').flatMap((name) => expandVip(name))));
  const active = [...vips.keys()].filter((name) => used.has(name));
  firewall.dnat = active.map((name) => vips.get(name).rule);
  for (const name of active) {
    const node = entries('firewall vip').get(name);
    if (value(node, 'arp-reply', 'enable') !== 'enable') notCompared(`proxy ARP, which is off for virtual IP ${name}`, span(node));
  }

  // Which of two overlapping virtual IPs wins is not settled here.
  const overlaps = (a, b) => a.low <= b.high && b.low <= a.high;
  for (const [i, first] of firewall.dnat.entries()) {
    for (const second of firewall.dnat.slice(i + 1)) {
      const [a, b] = [first.match, second.match];
      const samePlace = overlaps(a.destination.ranges[0], b.destination.ranges[0])
        && (first.in === 'any' || second.in === 'any' || first.in.some((each) => second.in.includes(each)));
      const [one, two] = [a.services.terms[0], b.services.terms[0]];
      const samePorts = one.protocol === 'any' || two.protocol === 'any' || (one.protocol === two.protocol
        && (!one.destinationPorts || overlaps({ low: one.destinationPorts[0], high: one.destinationPorts[1] }, { low: two.destinationPorts[0], high: two.destinationPorts[1] })));
      if (!samePlace || !samePorts) continue;
      for (const rule of [first, second]) {
        const vip = vips.get(rule.name);
        rule.unread.push(unreadEntry({ line: vip.whole.line, shown: `overlapping virtual IPs ${first.name} and ${second.name}` }, `${vips.get(first.name).key}+${vips.get(second.name).key}`));
      }
    }
  }

  // ---- address pools ----

  const POOL_KEYS = words(`type startip endip arp-reply arp-intf associated-interface comments block-size num-blocks-per-user pba-timeout
    port-per-user startport endport subnet-broadcast-in-ippool nat64 add-nat64-route privileged-port-use-pba
    source-startip source-endip`);
  /** Ranges of the named pools. */
  function pool(names, family, statement) {
    const ranges = [];
    const bad = [];
    for (const name of names) {
      const node = entries(`firewall ippool${family === 4 ? '' : '6'}`).get(name);
      const range = node && rangeFrom(value(node, 'startip'), value(node, 'endip'), family);
      if (!node || !range) {
        bad.push(statement);
        continue;
      }
      bad.push(...strangers(node, POOL_KEYS));
      // Other pool types limit how many sessions each source may open.
      if (value(node, 'type', 'overload') !== 'overload') bad.push({ line: node.line, text: `ippool ${name}: ${node.body.join('; ')}`, shown: `ippool ${name}` });
      // A fixed-port-range pool serves only the listed sources.
      if (node.props.has('source-startip') || value(node, 'nat64', 'disable') === 'enable') bad.push({ line: node.line, text: `ippool ${name}: ${node.body.join('; ')}`, shown: `ippool ${name}` });
      ranges.push(range);
      if (value(node, 'arp-reply', 'enable') !== 'enable') notCompared(`proxy ARP, which is off for address pool ${name}`, span(node));
    }
    return { ranges, bad };
  }

  const translation = (kind, ranges = [], map = []) => ({ kind, ranges, map });

  // ---- interfaces in a policy ----

  function interfaces(node, key, bad) {
    const names = values(node, key);
    const statement = node.props.get(key) ?? { line: node.line, text: `policy without ${key}`, shown: `policy without ${key}` };
    if (!names.length) bad.push(statement);
    if (names.includes('any')) return 'any';
    const found = [];
    for (const name of names) {
      const zone = zones.get(name);
      if (zone) {
        found.push(...zone.members);
        bad.push(...zone.bad);
      } else if (links.has(name)) found.push(name);
      else bad.push(statement);
    }
    return names.length ? [...new Set(found)] : 'any';
  }

  // ---- what depends on the release ----

  /** Whether a deny policy that does not say has match-vip on; null when this release is not in the table. */
  const matchVipDefault = () => {
    if (!version) return null;
    const [major, minor, patch] = version.slice(1).map(Number);
    if (major === 6 && minor >= 4) return false;
    if (major !== 7) return null;
    if (minor === 0) return false;
    if (minor === 2) return patch >= 4;
    return minor === 4 || minor === 6;
  };

  /**
   * Whether srcaddr-negate and dstaddr-negate also negate the IPv6 lists. Up to 7.2.0 the reference has one
   * flag for both; from 7.2.3 IPv6 has its own. null: a release neither reference page covers.
   */
  const oneNegateFlag = () => {
    const [major, minor, patch] = version ? version.slice(1).map(Number) : [];
    if (major !== 7) return null;
    if (minor === 0 || (minor === 2 && patch === 0)) return true;
    return (minor === 2 && patch >= 3) || minor === 4 || minor === 6 ? false : null;
  };
  /** A question about this release. Without a version in the header, two equal configs may still differ. */
  const releaseCondition = (name, label, node) => condition(`fortigate:${name}:${release}`, `${label} in FortiOS ${release || '(version not in the config)'}`, node, { shared: release !== '' });

  // Lists added to or changed from Fortinet's internet service database, and the names it uses.
  const databaseLines = [...sections].filter(([path]) => /^firewall (internet-service|vendor-mac|region|city|country)/.test(path)).flatMap(([path, node]) => [`config ${path}`, ...node.body]);
  const databaseText = databaseLines.length ? `:${expand(databaseLines)}` : '';
  const scheduleLines = new Set();

  // ---- policies ----

  const rules = [];
  const names = new Set();
  const ruleNames = new Set();
  for (const [id, node] of policies) {
    let name = value(node, 'name') || `policy ${id}`;
    if (names.has(name)) name = `${name} (${id})`;
    names.add(name);
    const bad = [];
    const statement = (key) => node.props.get(key) ?? { line: node.line, text: `policy ${id} has no ${key}`, shown: `policy ${id} has no ${key}` };
    const on = (key) => value(node, key, 'disable') === 'enable';

    for (const each of strangers(node, new Set([...POLICY_USED, ...POLICY_NO_EFFECT]))) {
      bad.push(each);
    }
    for (const key of ['internet-service', 'internet-service-src']) {
      if (value(node, key, 'disable') !== 'disable' && !on(key)) bad.push(statement(key));
    }

    const inLinks = interfaces(node, 'srcintf', bad);
    const outLinks = interfaces(node, 'dstintf', bad);
    const actionText = value(node, 'action', 'deny');
    if (actionText !== 'accept' && actionText !== 'deny') bad.push(statement('action'));
    const action = actionText === 'accept' ? 'permit' : 'drop';
    // Releases before 6.4.3 allowed these on accept policies, with effects not settled here.
    for (const key of ['match-vip', 'match-vip-only']) if (action === 'permit' && on(key)) bad.push(statement(key));

    const extra = [];
    const identities = [];
    for (const [key, paths] of [['groups', ['user group']], ['users', ['user local']], ['fsso-groups', ['user adgrp']]]) {
      for (const each of values(node, key)) {
        const definition = paths.map((path) => expand(entries(path).get(each)?.body ?? [])).join('');
        // A name the config does not define, a disabled user or an empty group may match nothing.
        const entry = paths.map((path) => entries(path).get(each)).find(Boolean);
        const real = entry && value(entry, 'status', 'enable') !== 'disable' && (key !== 'groups' || values(entry, 'member').length > 0);
        identities.push(condition(`fortigate:${key}:${each}:${definition}`, `${key} ${each}`, node, real ? { real: true } : {}));
      }
    }
    if (identities.length) extra.push(identities);
    if (node.props.has('application')) {
      extra.push(values(node, 'application').map((app) => {
        const shared = sharedAppName('fortigate', app);
        return condition(shared ? `app:${shared}` : `fortigate:application:${app}`, `application ${app}`, node, { assumption: Boolean(shared), real: true });
      }));
    }

    const when = node.props.has('schedule') ? schedule(value(node, 'schedule'), statement('schedule')) : { always: false, conditions: [], bad: [statement('schedule')] };
    bad.push(...when.bad);
    if (!when.always && when.conditions.length) {
      extra.push(when.conditions);
      for (const line of when.conditions.flatMap((each) => each.lines)) scheduleLines.add(line);
    }

    // An internet service entry stands for addresses and ports from Fortinet's database.
    const database = (prefix) => {
      const items = [`name`, `id`].flatMap((kind) => values(node, `${prefix}-${kind}`).map((item) => [`${prefix}-${kind}`, item]));
      if (!items.length) bad.push(statement(prefix));
      return items.map(([kind, item]) => condition(`fortigate:${kind}:${item}${databaseText}`, `${prefix} ${item}`, node, { real: true }));
    };
    const toDatabase = on('internet-service');
    const fromDatabase = on('internet-service-src');
    if (toDatabase) extra.push(database('internet-service'));
    if (fromDatabase) extra.push(database('internet-service-src'));
    for (const prefix of ['internet-service', 'internet-service-src']) {
      if (!on(prefix) && (node.props.has(`${prefix}-name`) || node.props.has(`${prefix}-id`))) bad.push(statement(node.props.has(`${prefix}-name`) ? `${prefix}-name` : `${prefix}-id`));
    }

    let services = anyService();
    let icmp4 = false;
    if (!toDatabase) {
      if (!values(node, 'service').length) bad.push(statement('service'));
      else {
        const each = values(node, 'service').map((item) => service(item, statement('service')));
        services = { terms: each.flatMap((one) => one.terms), conditions: each.flatMap((one) => one.conditions), negated: on('service-negate') };
        bad.push(...each.flatMap((one) => one.bad));
        icmp4 = services.terms.some((term) => term.protocol === 1);
      }
    }

    // Virtual IPs in dstaddr stand for the traffic they translated; other names are addresses.
    const destinationNames = values(node, 'dstaddr');
    const vipNames = destinationNames.filter(isVip);
    const viaVip = vipNames.flatMap((each) => expandVip(each)).filter((each) => active.includes(each));
    for (const each of vipNames) bad.push(...vipProblems(each, statement('dstaddr')));
    if (vipNames.length && (central || on('dstaddr-negate') || viaVip.length === 0)) bad.push(statement('dstaddr'));
    for (const each of values(node, 'dstaddr6')) if (entries('firewall vip6').has(each) || entries('firewall vipgrp6').has(each)) bad.push(statement('dstaddr6'));

    const side = (key, list, family) => {
      if (!list.length) return null;
      const each = list.map((item) => address(item, family, statement(key)));
      for (const one of each) bad.push(...one.bad);
      return { ranges: each.flatMap((one) => one.ranges), conditions: each.flatMap((one) => one.conditions), negated: on(`${key}-negate`) };
    };
    const everything = (family) => ({ ranges: [family === 4 ? ANY4 : ANY6], conditions: [], negated: false });
    const sources = new Map([[4, fromDatabase ? everything(4) : side('srcaddr', values(node, 'srcaddr'), 4)], [6, side('srcaddr6', values(node, 'srcaddr6'), 6)]]);
    const destinations = new Map([
      [4, toDatabase ? everything(4) : side('dstaddr', destinationNames.filter((each) => !isVip(each)), 4)],
      [6, side('dstaddr6', values(node, 'dstaddr6'), 6)],
    ]);
    const half4 = Boolean(sources.get(4)) !== Boolean(destinations.get(4) || vipNames.length);
    const half6 = Boolean(sources.get(6)) !== Boolean(destinations.get(6));
    if (half4 || half6 || !(sources.get(4) || sources.get(6))) bad.push(statement('srcaddr'));
    if ((toDatabase || fromDatabase) && (values(node, 'srcaddr6').length || values(node, 'dstaddr6').length)) bad.push(statement('srcaddr6'));

    // Source translation.
    let snat = null;
    const natOn = on('nat');
    const poolOn = on('ippool');
    for (const key of ['nat', 'ippool']) if (!['enable', 'disable'].includes(value(node, key, 'disable'))) bad.push(statement(key));
    if (central) {
      // Fortinet documents the NAT option of IPv4 policies as skipped under central NAT; IPv6 is not covered.
      if (natOn && sources.get(6)) bad.push(statement('nat'));
    } else if (action === 'permit') {
      snat = translation(natOn ? 'egress-address' : 'none');
      if (natOn && poolOn) {
        const pools4 = pool(values(node, 'poolname'), 4, statement('poolname'));
        const pools6 = pool(values(node, 'poolname6'), 6, statement('poolname6'));
        bad.push(...pools4.bad, ...pools6.bad);
        const ranges = [...pools4.ranges, ...pools6.ranges];
        if (ranges.length) snat = translation('pool', ranges);
        // What a family without a pool of its own is translated to is not settled here.
        if ((sources.get(4) && !pools4.ranges.length) || (sources.get(6) && !pools6.ranges.length)) bad.push(statement('ippool'));
      }
    }

    // What destination translation a policy without the virtual IP sees.
    let plain = central ? 'either' : 'none';
    const matchVip = node.props.has('match-vip') ? on('match-vip') : matchVipDefault();
    let vipTraffic = null; // [virtual IPs, condition]: translated traffic this deny may also match
    if (!central && action === 'drop' && on('match-vip-only')) plain = active;
    else if (!central && action === 'drop' && active.length && !vipNames.length) {
      if (matchVip === true) plain = 'either';
      else if (matchVip === null) vipTraffic = [active, releaseCondition('match-vip-default', 'match-vip is on by default', node)];
    } else if (!central && action === 'drop' && matchVip !== false && destinationNames.length > vipNames.length) {
      // Whether match-vip still reaches other virtual IPs when the policy also names one is not settled.
      const others = active.filter((each) => !viaVip.includes(each));
      if (others.length) vipTraffic = [others, releaseCondition('match-vip-with-vip', 'match-vip also applies beside a named virtual IP', node)];
    }

    // Releases with one negate flag apply it to the IPv6 lists too.
    const flags = ['srcaddr', 'dstaddr'].filter((key) => on(`${key}-negate`) && sources.get(6) && destinations.get(6) && !node.props.has(`${key}6-negate`));
    const single = flags.length ? oneNegateFlag() : false;
    const negate6 = () => {
      for (const key of flags) (key === 'srcaddr' ? sources : destinations).get(6).negated = true;
    };
    if (single === true) negate6();

    // One model rule per IP version when their address lists cannot be merged.
    const present = [4, 6].filter((family) => sources.get(family) && destinations.get(family));
    const separate = flags.length || present.some((family) => [sources.get(family), destinations.get(family)].some((each) => each.negated || each.conditions.length))
      || (icmp4 && present.includes(6)) || toDatabase || fromDatabase;
    const groups = separate ? present.map((family) => [family]) : present.length ? [present] : [];
    const merged = (side_, families) => ({
      ranges: families.flatMap((family) => side_.get(family).ranges),
      conditions: families.flatMap((family) => side_.get(family).conditions),
      negated: side_.get(families[0]).negated,
    });
    const variants = groups.map((families) => ({
      families, dnat: plain, source: merged(sources, families), destination: merged(destinations, families), conditions: extra,
      // Whether FortiOS applies an ICMP service to ICMPv6 differs between releases.
      unsure: icmp4 && families.includes(6) ? [statement('service')] : [],
      label: families.length === 1 && families[0] === 6 && present.includes(4) ? ' (IPv6)' : '',
    }));
    if (flags.length && single === null) {
      // Both readings, each behind its own question, so neither is ever taken as certain.
      const at = variants.findIndex((each) => each.families.includes(6));
      const own = variants[at];
      const negated = (list, key) => ({ ...list, negated: list.negated || flags.includes(key) });
      variants.splice(at, 1,
        { ...own, source: negated(own.source, 'srcaddr'), destination: negated(own.destination, 'dstaddr'),
          conditions: [...extra, [releaseCondition('negate-covers-ipv6', 'the negate flag covers IPv6', node)]] },
        { ...own, label: `${own.label} (not negated)`, conditions: [...extra, [releaseCondition('negate-leaves-ipv6', 'the negate flag leaves IPv6 alone', node)]] });
    }
    if (vipTraffic && sources.get(4) && destinations.get(4)) {
      const [dnat, question] = vipTraffic;
      const label = vipNames.length ? ' (other VIP traffic)' : ' (VIP traffic)';
      variants.push({ families: [4], dnat, source: sources.get(4), destination: destinations.get(4), conditions: [...extra, [question]], unsure: [], label });
    }
    if (viaVip.length && sources.get(4)) {
      variants.push({ families: [4], dnat: viaVip, source: sources.get(4), destination: everything(4), conditions: extra, unsure: [], label: variants.length ? ' (VIP)' : '' });
    }
    if (!variants.length) {
      if (!bad.length) bad.push(statement('srcaddr'));
      variants.push({ families: [4, 6], dnat: 'either', source: anyMatch().source, destination: anyMatch().destination, conditions: [], unsure: [], label: '' });
    }

    const unreadKey = () => `fortigate:policy:${name}:${expand(node.body)}`;
    const build = (variant, label, source, out, to, unsure) => {
      const all = [...bad, ...variant.unsure, ...unsure];
      const key = all.length ? unreadKey() : '';
      let ruleName = `${name}${variant.label}${label}`;
      while (ruleNames.has(ruleName)) ruleName += ` (${id})`;
      ruleNames.add(ruleName);
      return {
        name: ruleName, lines: span(node), in: inLinks, out, action, snat: to,
        match: { families: variant.families, source, destination: variant.destination, destinationView: 'translated', dnat: variant.dnat, services, conditions: variant.conditions },
        unread: all.map((each) => unreadEntry(each, key)),
      };
    };

    // A one-to-one virtual IP also rewrites the source of its server's own sessions when the policy does NAT.
    const sourceVips = [];
    if (!central && action === 'permit' && natOn && variants.some((variant) => variant.families.includes(4))) {
      for (const vipName of active) {
        const vip = vips.get(vipName);
        if (!vip.inside || (vip.forward && !vip.natSourceVip) || (poolOn && !vip.natSourceVip)) continue;
        if (links.has(vip.extintf) && outLinks !== 'any' && !outLinks.includes(vip.extintf)) continue;
        for (const variant of variants.filter((each) => each.families.includes(4))) {
          const source = variant.source;
          let ranges = null;
          const unsure = [];
          if (source.conditions.length) {
            unsure.push(vip.whole);
            ranges = [vip.inside];
          } else {
            const own = source.ranges.filter((range) => range.family === 4);
            ranges = intersectRanges(source.negated ? subtractRanges([ANY4], own) : own, vip.inside);
          }
          if (!ranges.length) continue;
          if (vip.forward || vip.filtered || vip.rule.unread.length) unsure.push(vip.whole);
          if (sourceVips.some((other) => other.variant === variant && other.ranges.some((a) => ranges.some((b) => overlaps(a, b))))) unsure.push(vip.whole);
          const offset = ranges.map((range) => ({ low: range.low, high: range.high, toLow: vip.rule.map[0] ? vip.rule.map[0].low + (range.low - vip.inside.low) : range.low }));
          sourceVips.push({ variant, ranges, unsure, vipName, map: offset, out: links.has(vip.extintf) ? [vip.extintf] : outLinks });
        }
      }
    }
    for (const each of sourceVips) {
      const narrowed = { ...each.variant, families: [4] };
      rules.push(build(narrowed, ` (source VIP ${each.vipName})`, { ranges: each.ranges, conditions: [], negated: false }, each.out, translation('mapped', [], each.map), each.unsure));
    }
    for (const variant of variants) rules.push(build(variant, '', variant.source, outLinks, snat, []));
    // The model cannot say "translates to something unknown", so doubt about a NAT policy is also listed here.
    const doubts = [...bad, ...sourceVips.flatMap((each) => each.unsure)];
    if (natOn && action === 'permit' && doubts.length) {
      firewall.notUnderstood.push({ ...unreadEntry(doubts[0], `fortigate:nat:${unreadKey()}`), scope: 'nat' });
    }

    const profiles = PROFILES.filter((key) => node.props.has(key));
    if (profiles.length && on('utm-status')) notCompared(`inspection profiles on policy ${name}: ${profiles.join(', ')}`, span(node));
  }
  if (scheduleLines.size) {
    const zone = section('system global').props.get('timezone');
    notCompared('the clock and time zone, which decide when schedules apply', zone ? [zone.line] : [...scheduleLines]);
  }
  firewall.stages = [{ rules, otherwise: [...intrazone, { in: 'any', out: 'any', action: 'drop' }] }];

  // ---- central source NAT ----

  if (central) {
    // Whether a one-to-one virtual IP translates its server's sessions without nat-source-vip is not settled here.
    for (const vipName of active) {
      const vip = vips.get(vipName);
      if (!vip.inside || (vip.forward && !vip.natSourceVip)) continue;
      const certain = vip.natSourceVip && !vip.forward && !vip.filtered && !vip.rule.unread.length;
      firewall.snat.push({
        name: `VIP ${vipName}`, lines: vip.rule.lines, in: 'any', out: vip.extintf === 'any' || !links.has(vip.extintf) ? 'any' : [vip.extintf], outView: 'final',
        match: { ...anyMatch(), families: [4], source: { ranges: [vip.inside], conditions: [], negated: false }, destinationView: 'translated' },
        to: translation('mapped', [], vip.rule.map[0] ? [{ low: vip.inside.low, high: vip.inside.high, toLow: vip.rule.map[0].low }] : []),
        unread: certain ? [] : [unreadEntry(vip.whole, `${vip.key}:source`)],
      });
    }
    const CENTRAL_KEYS = words(`policyid uuid status type srcintf dstintf orig-addr orig-addr6 dst-addr dst-addr6 protocol orig-port
      dst-port nat nat-port nat-ippool nat-ippool6 comments port-random port-preserve`);
    for (const [id, node] of entries('firewall central-snat-map')) {
      if (value(node, 'status', 'enable') !== 'enable') continue;
      const bad = strangers(node, CENTRAL_KEYS);
      const statement = (key) => node.props.get(key) ?? { line: node.line, text: `central-snat-map ${id} has no ${key}`, shown: `central-snat-map ${id} has no ${key}` };
      const family = value(node, 'type', 'ipv4') === 'ipv6' ? 6 : 4;
      const suffix = family === 4 ? '' : '6';
      const side = (key) => {
        if (!values(node, key).length) bad.push(statement(key));
        const each = values(node, key).map((item) => address(item, family, statement(key)));
        for (const one of each) bad.push(...one.bad);
        return { ranges: each.flatMap((one) => one.ranges), conditions: each.flatMap((one) => one.conditions), negated: false };
      };
      const match = { ...anyMatch(), families: [family], source: side(`orig-addr${suffix}`), destination: side(`dst-addr${suffix}`), destinationView: 'translated' };
      const protocol = Number(value(node, 'protocol', '0'));
      for (const key of ['orig-port', 'dst-port']) if (values(node, key).length > 1) bad.push(statement(key));
      const originalPort = value(node, 'orig-port', '0');
      const destinationPort = value(node, 'dst-port', '0');
      if (protocol !== 0) {
        const term = anyProtocol(protocol);
        if (originalPort !== '0') term.sourcePorts = portTerms(protocol, originalPort)?.destinationPorts ?? (bad.push(statement('orig-port')), null);
        if (destinationPort !== '0') term.destinationPorts = portTerms(protocol, destinationPort)?.destinationPorts ?? (bad.push(statement('dst-port')), null);
        if (![6, 17, 132].includes(protocol) && (term.sourcePorts || term.destinationPorts)) bad.push(statement('protocol'));
        else match.services = { terms: [term], conditions: [], negated: false };
      } else if (originalPort !== '0' || destinationPort !== '0') bad.push(statement('protocol'));
      let to = translation('none');
      if (value(node, 'nat', 'enable') === 'enable') {
        const key = `nat-ippool${suffix}`;
        to = translation('egress-address');
        if (values(node, key).length) {
          const pools = pool(values(node, key), family, statement(key));
          bad.push(...pools.bad);
          if (pools.ranges.length) to = translation('pool', pools.ranges);
        }
      }
      const inLinks = interfaces(node, 'srcintf', bad);
      const outLinks = interfaces(node, 'dstintf', bad);
      const key = `fortigate:central-snat:${id}:${expand(node.body)}`;
      firewall.snat.push({ name: `central-snat ${id}`, lines: span(node), in: inLinks, out: outLinks, outView: 'final', match, to, unread: bad.map((each) => unreadEntry(each, key)) });
    }
  }

  for (const rule of [...firewall.dnat, ...firewall.snat]) {
    for (const each of rule.unread) firewall.notUnderstood.push({ ...each, scope: 'nat' });
  }

  // ---- sections outside the policy ----

  // A table holds only entries; a "set", "append" or the like left beside them was not applied.
  for (const [path, node] of sections) {
    if (!TABLES.test(path)) continue;
    const scope = path.startsWith('router static') ? 'routes' : /^firewall (vip|ippool|central-snat)/.test(path) ? 'nat'
      : /^(system|vpn) /.test(path) ? 'links' : 'policy';
    for (const each of [...node.props.values(), ...node.extra]) notUnderstood(each, scope, path, node);
  }

  for (const [path, what] of [['firewall local-in-policy', 'local-in policies (traffic to the firewall)'],
    ['firewall local-in-policy6', 'local-in policies (traffic to the firewall)'], ['firewall DoS-policy', 'DoS policies'],
    ['firewall DoS-policy6', 'DoS policies'], ['firewall interface-policy', 'interface inspection policies'],
    ['firewall multicast-policy', 'multicast policies'], ['firewall ttl-policy', 'TTL policies'],
    ['firewall proxy-policy', 'explicit proxy policies'], ['firewall shaping-policy', 'traffic shaping policies'],
    ['vpn ipsec phase2-interface', 'which traffic each IPsec tunnel encrypts']]) {
    const found = [...entries(path).values()];
    if (found.length) notCompared(what, found.flatMap(span));
  }
  // Sections this reader handles or that cannot change what happens to a forwarded packet.
  const HANDLED = /^(firewall (address6?|addrgrp6?|multicast-address6?|service (custom|group|category)|schedule (recurring|onetime|group)|vip6?|vipgrp6?|ippool6?|policy|central-snat-map|wildcard-fqdn .*|internet-service.*|profile-.*|ssl-ssh-profile|ssl .*|ssh .*|shaper .*|shaping-profile|shaping-policy|traffic-class|local-in-policy6?|DoS-policy6?|interface-policy6?|multicast-policy6?|ttl-policy|proxy-.*|decrypted-traffic-mirror|sniffer|auth-portal|identity-based-route|vendor-mac|region|city|country)|router (static6?|policy6?|bgp|ospf6?|rip|ripng|isis|multicast6?|setting|access-list6?|prefix-list6?|route-map|community-list|aspath-list|key-chain|bfd6?))$/;
  for (const [path, node] of sections) {
    if (!/^(firewall|router) /.test(path) || HANDLED.test(path)) continue;
    const scope = path.startsWith('router') ? 'routes' : 'policy';
    const found = node.entries.size ? [...node.entries].map(([id, each]) => [`${path} ${id}`, each])
      : node.body.length > 1 ? [[path, node]] : [];
    for (const [text, block] of found) notUnderstood({ line: block.line, text }, scope, path, block);
  }
  const SETTING_KEYS = words(`opmode ngfw-mode central-nat inspection-mode comments allow-subnet-overlap v4-ecmp-mode ecmp-max-paths
    sip-nat-trace 
    bfd bfd-desired-min-tx bfd-required-min-rx bfd-detect-mult bfd-dont-enforce-src-port 
    multicast-ttl-notchange lldp-reception lldp-transmission firewall-session-dirty deny-tcp-with-icmp
    ike-session-resume ike-quick-crash-detect ike-dn-format ike-port ike-natt-port ike-policy-route location-id device
    email-portal-check-dns link-down-access prp-trailer-action`);
  for (const each of strangers(settings, SETTING_KEYS)) {
    if (!each.key?.startsWith('gui-')) notUnderstood(each, 'policy', 'system settings', settings);
  }

  return firewall;
}
