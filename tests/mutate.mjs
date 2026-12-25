// Ways to change the office samples, and the packets to check an answer with. Used by system.test.mjs.

import { readFileSync } from 'node:fs';

import { compareFirewalls } from '../src/compare.js';

import { evaluate } from '../src/evaluate.js';
import { pairLinks, parseMap } from '../src/links.js';
import { PORT_PROTOCOLS, outcomeKey } from '../src/model.js';
import { formatIp, rangeOf, widthOf } from '../src/ip.js';
import { outcomeOf } from '../src/oracle.js';
import { readConfig } from '../src/readers/index.js';
import { createSets } from '../src/sets.js';

/** The five sample configs. format: how a statement is added; tunnel: the one link that needs a map line. */
export const SAMPLES = [
  { file: 'office.srx.set', format: 'set', tunnel: 'st0.0' },
  { file: 'office.srx.conf', format: 'curly', tunnel: 'st0.0' },
  { file: 'office.fortigate.conf', format: 'fortigate', tunnel: 'hq-vpn' },
  { file: 'office.panos.xml', format: 'xml', tunnel: 'tunnel.1' },
  { file: 'office.asa.cfg', format: 'asa', tunnel: 'vpn' },
].map((sample) => ({ ...sample, text: readFileSync(new URL(`samples/${sample.file}`, import.meta.url), 'utf8') }));

export const sampleOf = (file) => SAMPLES.find((sample) => sample.file === file);

/** The link map that pairs the tunnels of two samples. */
export const mapBetween = (left, right) => (left.tunnel === right.tunnel ? '' : `${left.tunnel} = ${right.tunnel}`);

/** Apply [from, to] text edits. Each `from` must occur exactly once, so that a changed sample cannot make a test empty. */
export function edit(text, edits) {
  return edits.reduce((result, [from, to]) => {
    const parts = result.split(from);
    if (parts.length !== 2) throw new Error(`"${from}" occurs ${parts.length - 1} times, not once`);
    return parts.join(to);
  }, text);
}

/** Lines `first` up to and including the next line that equals `end`, as one string. */
export function block(text, first, end) {
  const from = text.indexOf(first);
  const to = text.indexOf(end, from + first.length);
  if (from < 0 || to < 0) throw new Error(`no block from "${first}"`);
  return text.slice(from, to + end.length);
}

// ---- Invented statements and deletions ----

const indentOf = (line) => line.match(/^\s*/)[0];

/**
 * Every place a statement can be added: {at: line number of the new line, added, text: the changed config}.
 * One statement per place, at the level of that place.
 */
export function insertions({ format, text }) {
  const lines = text.split('\n');
  const after = (index, added) => ({ at: index + 2, added, text: [...lines.slice(0, index + 1), added, ...lines.slice(index + 1)].join('\n') });
  if (format === 'set') {
    // A sibling at every level of every line's path.
    const seen = new Set();
    return lines.flatMap((line, index) => {
      const words = line.split(' ');
      return words.slice(1).flatMap((_, depth) => {
        const added = [...words.slice(0, depth + 1), 'x-invented-knob'].join(' ');
        if (words[0] !== 'set' || seen.has(added)) return [];
        seen.add(added);
        return [after(index, added)];
      });
    });
  }
  if (format === 'xml') {
    // As the first child of every element that holds elements, and as the next sibling of every element.
    const found = [];
    const open = [];
    const tags = /<(\/?)([\w.-]+)(?:\s[^<>]*?)?(\/?)>/g;
    for (const tag of text.matchAll(tags)) {
      const [whole, closing, name, empty] = tag;
      const end = tag.index + whole.length;
      if (closing) open.pop();
      const holds = !closing && !empty && /^\s*</.test(text.slice(end));
      // `added` says where: the elements around the new one.
      const place = holds ? [...open, name] : open.slice();
      if (!closing && !empty) open.push(name);
      if (!(holds || ((closing || empty) && name !== 'config'))) continue;
      const changed = `${text.slice(0, end)}\n<x-invented-knob>yes</x-invented-knob>${text.slice(end)}`;
      const added = `${place.join('/')}${holds ? '' : ` after ${name}`}`;
      found.push({ at: text.slice(0, end).split('\n').length + 1, added, text: changed });
    }
    return found;
  }
  return lines.flatMap((line, index) => {
    if (line.trim() === '' && index === lines.length - 1) return [];
    const next = lines[index + 1] ?? '';
    const indent = indentOf(line);
    if (format === 'curly') return [after(index, `${indent}${line.trimEnd().endsWith('{') ? '    ' : ''}x-invented-knob 5;`)];
    if (format === 'asa') {
      // Inside a block while the next line is indented, else at the line's own level.
      const inner = indentOf(next).length > indent.length ? indentOf(next) : indent;
      return [after(index, `${inner}x-invented-knob 5`)];
    }
    const opens = /^\s*(config|edit) /.test(line);
    return [after(index, `${indent}${opens ? '    ' : ''}set x-invented-knob enable`)];
  });
}

/** Every config with one line taken out. */
export function deletions({ text }) {
  const lines = text.replace(/\n$/, '').split('\n');
  return lines.map((line, index) => ({ at: index + 1, removed: line, text: lines.filter((_, each) => each !== index).join('\n') }));
}

/** The nearest lines above with less indentation: which block a place is in. */
export function pathTo(text, at) {
  const lines = text.split('\n').slice(0, at);
  let indent = indentOf(lines.at(-1)).length;
  const path = [];
  for (const line of lines.slice(0, -1).reverse()) {
    if (line.trim() === '' || indentOf(line).length >= indent || /^\s*(}|<\/|end$|next$)/.test(line)) continue;
    indent = indentOf(line).length;
    path.unshift(line.trim());
  }
  return path.join(' > ');
}

// ---- Packets ----

const generator = (seed) => {
  let state = seed;
  return (count) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * count);
  };
};

/**
 * Packets aimed at what the rules of the firewalls name, with each field sometimes moved elsewhere.
 * Without that aim a random packet almost never meets a narrow rule.
 * @param sides [{firewall, ids}] @returns a function giving the next packet
 */
export function packets(sides, table, family, seed = 1) {
  const random = generator(seed);
  const pick = (list) => list[random(list.length)];
  const limit = 1n << BigInt(widthOf(family));
  const inbound = table.rows.filter((row) => row.left !== null && row.right !== null).map((row) => row.id);
  const near = (low, high) => [low - 1n, low, low + (high - low) / 2n, high, high + 1n].filter((value) => value >= 0n && value < limit);
  const rules = sides.flatMap(({ firewall, ids }) => [...firewall.dnat, ...firewall.stages.flatMap((stage) => stage.rules), ...firewall.snat].map((rule) => ({ rule, ids })));
  const addresses = new Set([0n, limit - 1n]);
  const ports = new Set([0, 22, 53, 80, 443, 445, 2048, 3389, 8443, 65535]);
  for (const { firewall } of sides) {
    const prefixes = [...firewall.routes.map((route) => route.prefix), ...firewall.links.flatMap((link) => link.addresses)];
    for (const prefix of prefixes.filter((each) => each.family === family)) {
      const { low, high } = rangeOf(prefix);
      for (const value of [...near(low, high), prefix.value]) addresses.add(value);
    }
    for (const rule of firewall.dnat.filter((each) => each.family === family)) {
      for (const piece of rule.map) for (const value of [...near(piece.low, piece.high), piece.toLow]) addresses.add(value);
    }
  }
  for (const { rule } of rules) {
    for (const list of [rule.match.source, rule.match.destination]) {
      for (const range of list.ranges) if (range.family === family) for (const value of near(range.low, range.high)) addresses.add(value);
    }
  }
  const pool = [...addresses];
  const somewhere = () => (random(8) === 0 ? BigInt(random(2 ** 30)) * (family === 6 ? 1n << 90n : 4n) : pick(pool));
  const aimed = (list) => {
    const ranges = list.ranges.filter((range) => range.family === family);
    if (!ranges.length || random(4) === 0) return somewhere();
    const range = pick(ranges);
    return pick(near(range.low, range.high));
  };
  return () => {
    const { rule, ids } = pick(rules);
    const { match } = rule;
    const term = match.services.terms.length ? pick(match.services.terms) : null;
    let protocol = term && term.protocol !== 'any' && random(4) ? term.protocol : pick([1, 6, 17, 47, 58, 132]);
    if (protocol === (family === 4 ? 58 : 1)) protocol = family === 4 ? 1 : 58;
    let destinationPort = pick([...ports]);
    if (term?.destinationPorts && random(4)) {
      const [low, high] = term.destinationPorts;
      destinationPort = Math.min(65535, Math.max(0, pick([low - 1, low, high, high + 1])));
    }
    if (term?.icmp && random(4)) destinationPort = term.icmp.type * 256 + (term.icmp.code ?? random(2));
    if (protocol === 1 || protocol === 58) destinationPort = random(4) ? destinationPort % 65536 : pick([0, 2048, 32768]);
    const icmp = protocol === 1 || protocol === 58;
    const ported = PORT_PROTOCOLS.has(protocol);
    const linkOf = (list, fallback) => (list && list !== 'any' && list.length && random(4) ? ids.get(pick(list)) ?? pick(fallback) : pick(fallback));
    let destination = aimed(match.destination);
    // A rule that sees translated addresses is reached through the public ones.
    if (random(4) === 0) destination = somewhere();
    const holds = new Map();
    return {
      family,
      ingress: linkOf(rule.in, inbound),
      egress: linkOf(rule.out, table.rows.map((row) => row.id)),
      protocol,
      destination,
      destinationPort: ported || icmp ? destinationPort : 0,
      source: aimed(match.source),
      sourcePort: ported ? pick([...ports]) : 0,
      // Any condition asked about gets one answer for this packet, the same for both sides.
      conditions: { get: (name) => holds.get(name) ?? holds.set(name, random(2) === 1).get(name) },
    };
  };
}

const compared = (outcome) => (outcome.kind === 'same-link' ? 'drop' : outcomeKey(outcome));

/** The first packet two configs treat differently according to the oracle, or null. */
export function firstDifference(left, right, mapText = '', count = 2000) {
  const table = pairLinks(left, right, parseMap(mapText).entries);
  const sides = [{ firewall: left, ids: table.leftId }, { firewall: right, ids: table.rightId }];
  for (const family of [4, 6]) {
    const next = packets(sides, table, family, family);
    for (let i = 0; i < count / 2; i++) {
      const packet = next();
      const [one, other] = [outcomeOf(left, 'left', table.leftId, packet), outcomeOf(right, 'right', table.rightId, packet)];
      if (compared(one.outcome) !== compared(other.outcome)) {
        const shown = `${formatIp({ family, value: packet.source })} to ${formatIp({ family, value: packet.destination })} protocol ${packet.protocol} port ${packet.destinationPort} on row ${packet.ingress}`;
        return `${shown}: ${compared(one.outcome)} / ${compared(other.outcome)}`;
      }
    }
  }
  return null;
}

/** Run `count` packets through the oracle and the sets of one sample. @returns the packets that disagree */
export function oracleDisagreements(text, count) {
  const firewall = readConfig(text);
  const table = pairLinks(firewall, firewall, []);
  const wrong = [];
  const kinds = new Set();
  for (const family of [4, 6]) {
    const sets = createSets({ family });
    const result = evaluate(sets, firewall, 'left', table, family);
    const next = packets([{ firewall, ids: table.leftId }], table, family, family * 31);
    for (let i = 0; i < count / 2; i++) {
      const packet = next();
      // The sets hold only packets that exist: an ingress link that both sides have.
      const oracle = outcomeOf(firewall, 'left', table.leftId, packet);
      const held = result.outcomes.filter((each) => sets.has(each.set, packet));
      kinds.add(oracle.outcome.kind);
      let expected = null;
      if (held.length === 1) {
        const { outcome } = held[0];
        const source = outcome.source.startsWith('+') ? formatIp({ family, value: packet.source + BigInt(outcome.source.slice(1)) }) : outcome.source;
        expected = outcomeKey({ ...outcome, source });
      }
      if (expected !== outcomeKey(oracle.outcome)) wrong.push({ family, packet, held: held.length, expected, actual: outcomeKey(oracle.outcome) });
    }
  }
  return { wrong, kinds };
}

// ---- Planted changes and harmless rewrites ----

/** The 12 kinds of change every vendor must show. */
export const KINDS = [
  'wider source mask', 'wider destination mask', 'removed rule', 'swapped overlapping rules', 'permit to drop', 'lost protocol',
  'wider port range', 'dropped negation', 'changed next hop', 'changed DNAT target', 'changed source pool', 'rule disabled',
];

/** Swap the texts of two blocks that follow each other. */
const swap = (text, first, second) => edit(text, [[first + second, second + first]]);

// Each change: [kind, old text, new text, [difference kind, cause, deciding rule old, deciding rule new]].
// null is the default at the end of the policy. Old and new differ by exactly the planted change.
const srx = (text) => {
  const pooled = edit(text, [['then source-nat interface', 'then source-nat pool out\nset security nat source pool out address 203.0.113.5/32']]);
  const negated = edit(text, [['set security policies from-zone vpn to-zone trust policy hq-rdp then permit',
    // An IPv6 entry too: what a negated list of one IP version does to the other is uncertain.
    'set security policies from-zone vpn to-zone trust policy hq-rdp match source-address users-v6 source-address-excluded\nset security policies from-zone vpn to-zone trust policy hq-rdp then permit']]);
  const line = (start) => `${text.split('\n').find((each) => each.startsWith(start))}\n`;
  const pair = (from, to, name) => line(`set security policies from-zone ${from} to-zone ${to} policy ${name} match`) + line(`set security policies from-zone ${from} to-zone ${to} policy ${name} then`);
  return [
    ['wider source mask', text, edit(text, [['hq-admins 10.9.5.0/24', 'hq-admins 10.9.4.0/23']]), ['opened', 'policy', null, 'hq-rdp']],
    ['wider destination mask', text, edit(text, [['updates 198.51.100.0/24', 'updates 198.51.100.0/23']]), ['opened', 'policy', null, 'servers-updates']],
    ['removed rule', text, edit(text, [[pair('trust', 'dmz', 'users-files'), '']]), ['closed', 'policy', 'users-files', null]],
    ['swapped overlapping rules', text, edit(edit(text, [[pair('trust', 'untrust', 'users-web'), '']]),
      [[pair('trust', 'untrust', 'block-kiosk'), pair('trust', 'untrust', 'users-web') + pair('trust', 'untrust', 'block-kiosk')]]), ['opened', 'policy', 'block-kiosk', 'users-web']],
    ['permit to drop', text, edit(text, [['policy hq-app then permit', 'policy hq-app then deny']]), ['closed', 'policy', 'hq-app', 'hq-app']],
    ['lost protocol', text, edit(text, [['junos-dns-tcp junos-dns-udp junos-ntp', 'junos-dns-udp junos-ntp']]), ['closed', 'policy', 'users-dns-ntp', null]],
    ['wider port range', text, edit(text, [['rdp protocol tcp destination-port 3389', 'rdp protocol tcp destination-port 3389-3390']]), ['opened', 'policy', null, 'hq-rdp']],
    ['dropped negation', negated, edit(negated, [[' source-address-excluded', '']]), ['opened', 'policy', null, 'hq-rdp']],
    ['changed next hop', text, edit(text, [['next-hop 203.0.113.1', 'next-hop 203.0.113.4']]), ['changed', 'route', 'users-web', 'users-web']],
    ['changed DNAT target', text, edit(text, [['pool app-ssh address 10.1.20.10/32', 'pool app-ssh address 10.1.20.11/32']]), ['closed', 'destination-nat', 'admin-in', null]],
    ['changed source pool', pooled, edit(pooled, [['203.0.113.5/32', '203.0.113.6/32']]), ['changed', 'source-nat', 'users-web', 'users-web']],
    ['rule disabled', text, `${text}deactivate security policies from-zone vpn to-zone dmz policy hq-app\n`, ['closed', 'policy', 'hq-app', null]],
  ];
};

const fortigate = (text) => {
  const rule = (name) => {
    const at = text.indexOf(`        set name "${name}"`);
    return block(text.slice(text.lastIndexOf('    edit ', at)), '    edit ', '    next\n');
  };
  const custom = 'config firewall service custom\n';
  const split = edit(text, [[custom, `${custom}    edit "DNS-UDP"\n        set udp-portrange 53\n    next\n    edit "RDP-TCP"\n        set tcp-portrange 3389\n    next\n`],
    ['set service "RDP"', 'set service "RDP-TCP"']]);
  const negated = edit(text, [['set srcaddr "hq-admins"', 'set srcaddr "hq-admins"\n        set srcaddr-negate enable']]);
  const pooled = edit(text, [['set service "HTTP" "HTTPS" "UDP-443"\n        set nat enable', 'set service "HTTP" "HTTPS" "UDP-443"\n        set nat enable\n        set ippool enable\n        set poolname "out"'],
    [custom, `config firewall ippool\n    edit "out"\n        set startip 203.0.113.5\n        set endip 203.0.113.5\n    next\nend\n${custom}`]]);
  return [
    ['wider source mask', text, edit(text, [['10.9.5.0 255.255.255.0', '10.9.4.0 255.255.254.0']]), ['opened', 'policy', null, 'hq-rdp']],
    ['wider destination mask', text, edit(text, [['198.51.100.0 255.255.255.0', '198.51.100.0 255.255.254.0']]), ['opened', 'policy', null, 'servers-updates']],
    ['removed rule', text, edit(text, [[rule('users-files'), '']]), ['closed', 'policy', 'users-files', null]],
    ['swapped overlapping rules', text, swap(text, rule('block-kiosk'), rule('users-web')), ['opened', 'policy', 'block-kiosk', 'users-web']],
    ['permit to drop', text, edit(text, [[rule('hq-app'), rule('hq-app').replace('accept', 'deny')]]), ['closed', 'policy', 'hq-app', 'hq-app']],
    ['lost protocol', text, edit(split, [['set service "DNS" "NTP-UDP"', 'set service "DNS-UDP" "NTP-UDP"'], ['set service "RDP-TCP"', 'set service "RDP"']]), ['closed', 'policy', 'users-dns-ntp', null]],
    ['wider port range', split, edit(split, [['set tcp-portrange 3389', 'set tcp-portrange 3389-3390']]), ['opened', 'policy', null, 'hq-rdp']],
    ['dropped negation', negated, text, ['opened', 'policy', null, 'hq-rdp']],
    ['changed next hop', text, edit(text, [['set gateway 203.0.113.1\n', 'set gateway 203.0.113.4\n']]), ['changed', 'route', 'users-web', 'users-web']],
    ['changed DNAT target', text, edit(text, [['set mappedip "10.1.20.10"\n        set extintf "wan1"\n        set portforward enable\n        set extport 8443', 'set mappedip "10.1.20.11"\n        set extintf "wan1"\n        set portforward enable\n        set extport 8443']]), ['changed', 'destination-nat', 'admin-in', 'admin-in']],
    ['changed source pool', pooled, edit(pooled, [['set startip 203.0.113.5\n        set endip 203.0.113.5', 'set startip 203.0.113.6\n        set endip 203.0.113.6']]), ['changed', 'source-nat', 'users-web', 'users-web']],
    ['rule disabled', text, edit(text, [['set name "hq-app"', 'set name "hq-app"\n        set status disable']]), ['closed', 'policy', 'hq-app', null]],
  ];
};

const panos = (text) => {
  // The security rule of that name; NAT rules further down reuse two names.
  const rule = (name) => {
    const from = text.lastIndexOf('\n', text.indexOf(`<entry name="${name}">\n              <from>`)) + 1;
    return block(text.slice(from), '', '</entry>\n');
  };
  const inRule = (name, from, to) => edit(text, [[rule(name), edit(rule(name), [[from, to]])]]);
  // An IPv6 entry too: what a negated list of one IP version does to the other is uncertain.
  const negated = edit(text, [[rule('hq-rdp'), edit(rule('hq-rdp'), [['<member>hq-admins</member>', '<member>hq-admins</member><member>users-v6</member>'],
    ['<action>', '<negate-source>yes</negate-source>\n              <action>']])]]);
  const listed = inRule('hq-rdp', '<member>hq-admins</member>', '<member>hq-admins</member><member>users-v6</member>');
  const pooled = edit(text, [['<interface-address><interface>ethernet1/1</interface></interface-address>', '<translated-address><member>203.0.113.5</member></translated-address>']]);
  return [
    ['wider source mask', text, edit(text, [['10.9.5.0/24', '10.9.4.0/23']]), ['opened', 'policy', null, 'hq-rdp']],
    ['wider destination mask', text, edit(text, [['198.51.100.0/24', '198.51.100.0/23']]), ['opened', 'policy', null, 'servers-updates']],
    ['removed rule', text, edit(text, [[rule('users-files'), '']]), ['closed', 'policy', 'users-files', null]],
    ['swapped overlapping rules', text, swap(text, rule('block-kiosk'), rule('users-web')), ['opened', 'policy', 'block-kiosk', 'users-web']],
    ['permit to drop', text, inRule('hq-app', '<action>allow', '<action>drop'), ['closed', 'policy', 'hq-app', 'hq-app']],
    ['lost protocol', text, inRule('users-dns-ntp', '<member>tcp-53</member>', ''), ['closed', 'policy', 'users-dns-ntp', null]],
    ['wider port range', text, edit(text, [['<port>3389</port>', '<port>3389-3390</port>']]), ['opened', 'policy', null, 'hq-rdp']],
    ['dropped negation', negated, listed, ['opened', 'policy', null, 'hq-rdp']],
    ['changed next hop', text, edit(text, [['<ip-address>203.0.113.1</ip-address>', '<ip-address>203.0.113.4</ip-address>']]), ['changed', 'route', 'users-web', 'users-web']],
    ['changed DNAT target', text, edit(text, [['<translated-port>22</translated-port>', '<translated-port>2222</translated-port>']]), ['changed', 'destination-nat', 'admin-in', 'admin-in']],
    ['changed source pool', pooled, edit(pooled, [['<member>203.0.113.5</member>', '<member>203.0.113.6</member>']]), ['changed', 'source-nat', 'users-web', 'users-web']],
    ['rule disabled', text, inRule('hq-app', '<action>', '<disabled>yes</disabled>\n              <action>'), ['closed', 'policy', 'hq-app', null]],
  ];
};

const asa = (text) => {
  const kiosk = 'access-list USERS-IN extended deny ip host 10.1.10.200 any4\n';
  const app = 'access-list USERS-IN extended permit tcp object USERS-LAN object APP-SERVER object-group APP-PORTS\n';
  const files = 'access-list USERS-IN extended permit tcp object USERS-LAN object FILE-SERVER eq 445\n';
  const internal = 'access-list USERS-IN extended deny ip object USERS-LAN object-group INTERNAL\n';
  const pooled = edit(text, [['nat (users,outside) after-auto source dynamic USERS-LAN interface', 'nat (users,outside) after-auto source dynamic USERS-LAN PAT-POOL'],
    ['object network APP-SERVER\n', 'object network PAT-POOL\n host 203.0.113.5\nobject network APP-SERVER\n']]);
  return [
    ['wider source mask', text, edit(text, [['10.9.5.0 255.255.255.0', '10.9.4.0 255.255.254.0']]), ['opened', 'policy', null, 'VPN-IN line 2']],
    ['wider destination mask', text, edit(text, [['198.51.100.0 255.255.255.0 eq https', '198.51.100.0 255.255.254.0 eq https']]), ['opened', 'policy', null, 'SERVERS-IN line 1']],
    ['removed rule', text, edit(text, [[files, '']]), ['closed', 'policy', 'USERS-IN line 3', 'USERS-IN line 4']],
    ['swapped overlapping rules', text, swap(text, kiosk, app), ['opened', 'policy', 'USERS-IN line 1', 'USERS-IN line 1']],
    ['permit to drop', text, edit(text, [['permit tcp object HQ-NET object APP-SERVER', 'deny tcp object HQ-NET object APP-SERVER']]), ['closed', 'policy', 'VPN-IN line 1', 'VPN-IN line 1']],
    ['lost protocol', text, edit(text, [[' service-object tcp destination eq domain\n service-object udp', ' service-object udp']]), ['closed', 'policy', 'USERS-IN line 7', null]],
    ['wider port range', text, edit(text, [['eq 3389', 'range 3389 3390']]), ['opened', 'policy', null, 'VPN-IN line 2']],
    // An ASA access list has no negation. Its way to say "all but these" is a deny above a permit.
    ['dropped negation', text, edit(text, [[internal, '']]), ['opened', 'policy', 'USERS-IN line 5', 'USERS-IN line 5']],
    ['changed next hop', text, edit(text, [['0.0.0.0 0.0.0.0 203.0.113.1', '0.0.0.0 0.0.0.0 203.0.113.4']]), ['changed', 'route', 'USERS-IN line 6', 'USERS-IN line 6']],
    ['changed DNAT target', text, edit(text, [['object network WEB-SSH\n host 10.1.20.10', 'object network WEB-SSH\n host 10.1.20.11']]), ['closed', 'destination-nat', 'OUTSIDE-IN line 2', null]],
    ['changed source pool', pooled, edit(pooled, [['host 203.0.113.5', 'host 203.0.113.6']]), ['changed', 'source-nat', 'USERS-IN line 6', 'USERS-IN line 6']],
    ['rule disabled', text, edit(text, [['object APP-SERVER eq https\naccess-list VPN-IN', 'object APP-SERVER eq https inactive\naccess-list VPN-IN']]), ['closed', 'policy', 'VPN-IN line 1', null]],
  ];
};

/** Planted changes by sample file. */
export const CHANGES = new Map([['office.srx.set', srx], ['office.fortigate.conf', fortigate], ['office.panos.xml', panos], ['office.asa.cfg', asa]]);

/** Rewrites that change no packet's outcome: [kind, old text, new text]. */
export const REWRITES = new Map([
  ['office.srx.set', (text) => {
    const app = (name) => text.split('\n').filter((each) => each.includes(`policy ${name} `)).map((each) => `${each}\n`).join('');
    const web = 'set security policies from-zone trust to-zone untrust policy users-web';
    return [
      ['renamed object', text, text.replaceAll(/\bhq-admins\b/g, 'head-office-admins')],
      ['flattened group', edit(text, [['application [ junos-ssh junos-https ]', 'application app-ports\nset applications application-set app-ports application junos-ssh\nset applications application-set app-ports application junos-https']]), text],
      ['split rule', text, `${edit(text, [['application [ junos-http junos-https udp-443 ]', 'application [ junos-http junos-https ]']])}${web}-quic match source-address users destination-address any-ipv4 application udp-443\n${web}-quic then permit\n`],
      ['disjoint rules reordered', text, edit(text, [[app('users-app') + app('users-files'), app('users-files') + app('users-app')]])],
    ];
  }],
  ['office.fortigate.conf', (text) => {
    const rule = (name) => block(text.slice(text.lastIndexOf('    edit ', text.indexOf(`set name "${name}"`))), '    edit ', '    next\n');
    const web = rule('users-web');
    return [
      ['renamed object', text, text.replaceAll('"users-net"', '"lan"')],
      ['flattened group', edit(text, [['set service "HTTP" "HTTPS" "UDP-443"', 'set service "WEB"'],
        ['config firewall vip\n', 'config firewall service group\n    edit "WEB"\n        set member "HTTP" "HTTPS" "UDP-443"\n    next\nend\nconfig firewall vip\n']]), text],
      ['split rule', text, edit(text, [[web, web.replace(' "UDP-443"', '') + web.replace(/edit \d+/, 'edit 22').replace('"users-web"', '"users-quic"').replace('"HTTP" "HTTPS" ', '')]])],
      ['disjoint rules reordered', text, swap(text, rule('users-app'), rule('users-files'))],
    ];
  }],
  ['office.panos.xml', (text) => {
    const rule = (name) => block(text.slice(text.lastIndexOf('\n', text.indexOf(`<entry name="${name}">\n              <from>`)) + 1), '', '</entry>\n');
    const web = rule('users-web');
    const services = '<member>tcp-80</member><member>tcp-443</member><member>udp-443</member>';
    return [
      ['renamed object', text, text.replaceAll('hq-admins', 'head-office-admins')],
      ['flattened group', edit(text, [[services, '<member>web</member>'], ['<service>\n          <entry name="tcp-22">', `<service-group><entry name="web"><members>${services}</members></entry></service-group>\n          <service>\n          <entry name="tcp-22">`]]), text],
      ['split rule', text, edit(text, [[web, web.replace('<member>udp-443</member>', '') + web.replace('"users-web"', '"users-quic"').replace('<member>tcp-80</member><member>tcp-443</member>', '')]])],
      ['disjoint rules reordered', text, swap(text, rule('users-app'), rule('users-files'))],
    ];
  }],
  ['office.asa.cfg', (text) => {
    const app = 'access-list USERS-IN extended permit tcp object USERS-LAN object APP-SERVER object-group APP-PORTS\n';
    const files = 'access-list USERS-IN extended permit tcp object USERS-LAN object FILE-SERVER eq 445\n';
    const rdp = 'access-list VPN-IN extended permit tcp 10.9.5.0 255.255.255.0 object RDP-HOSTS eq 3389\n';
    return [
      ['renamed object', text, text.replaceAll(/\bHQ-NET\b/g, 'HEAD-OFFICE')],
      ['flattened group', text, edit(text, [[app, app.replace('object-group APP-PORTS', 'eq ssh') + app.replace('object-group APP-PORTS', 'eq https')]])],
      ['split rule', text, edit(text, [[rdp, rdp.replace('255.255.255.0', '255.255.255.128') + rdp.replace('10.9.5.0 255.255.255.0', '10.9.5.128 255.255.255.128')]])],
      ['disjoint rules reordered', text, swap(text, app, files)],
    ];
  }],
]);

// ---- Conditions, learned routes and IP versions ----

// Each edit of a base, and the change of one rule from permit to deny. Gives [name, old, new, the report's `when`].
const scheduled = 'set security policies from-zone vpn to-zone dmz policy hq-app';
const onSrx = (name, lines, when) => (text) => {
  const old = edit(text, [[`${scheduled} then permit`, `${lines}\n${scheduled} then permit`]]);
  return [name, old, edit(old, [[`${scheduled} then permit`, `${scheduled} then deny`]]), when];
};

/** A PAN-OS or FortiGate rule's text, changed inside. */
const within = (text, start, end, changes) => {
  const found = block(text.slice(text.indexOf(start)), start, end);
  return edit(text, [[found, edit(found, changes)]]);
};
const panosRule = (text, changes) => within(text, '<entry name="hq-app">\n              <from>', '</entry>\n', changes);
const onPanos = (name, prepare, when) => (text) => {
  const old = prepare(text);
  return [name, old, panosRule(old, [['<action>allow', '<action>drop']]), when];
};
const onFortigate = (name, prepare, when) => (text) => {
  const old = prepare(text);
  return [name, old, within(old, 'set name "hq-app"', '    next\n', [['set action accept', 'set action deny']]), when];
};
const fortiRule = (text, changes) => within(text, 'set name "hq-app"', '    next\n', changes);
const asaLine = 'access-list VPN-IN extended permit tcp object HQ-NET object APP-SERVER eq https';
const onAsa = (name, line, extra, when) => (text) => {
  const old = edit(text, [[asaLine, line], ['object network USERS-LAN\n', `${extra}object network USERS-LAN\n`]]);
  return [name, old, edit(old, [[line, line.replace('extended permit', 'extended deny')]]), when];
};

/** A rule for one application, user or schedule, changed from permit to deny. */
export const CONDITIONAL = new Map([
  ['office.srx.set', [
    onSrx('application', `${scheduled} match dynamic-application junos:SSL`, 'application junos:SSL'),
    onSrx('user', `${scheduled} match source-identity alice`, 'user alice'),
    onSrx('schedule', `${scheduled} scheduler-name office\nset schedulers scheduler office daily start-time 09:00:00 stop-time 17:00:00`, 'schedule office'),
  ]],
  ['office.fortigate.conf', [
    onFortigate('application', (text) => fortiRule(text, [['set name "hq-app"', 'set name "hq-app"\n        set internet-service enable\n        set internet-service-name "Google-Web"']]), 'internet-service Google-Web'),
    onFortigate('user', (text) => edit(fortiRule(text, [['set name "hq-app"', 'set name "hq-app"\n        set users "alice"']]),
      [['config firewall vip\n', 'config user local\n    edit "alice"\n        set type password\n    next\nend\nconfig firewall vip\n']]), 'users alice'),
    onFortigate('schedule', (text) => edit(fortiRule(text, [['set schedule "always"', 'set schedule "office"']]),
      [['config firewall vip\n', 'config firewall schedule recurring\n    edit "office"\n        set day monday\n        set start 09:00\n        set end 17:00\n    next\nend\nconfig firewall vip\n']]), 'schedule office'),
  ]],
  ['office.panos.xml', [
    onPanos('application', (text) => panosRule(text, [['<application><member>any</member>', '<application><member>facebook-base</member>']]), 'application facebook-base'),
    // A named user can only be matched where the source zone identifies users.
    onPanos('user', (text) => edit(panosRule(text, [['<source-user><member>any</member>', '<source-user><member>corp\\alice</member>']]),
      [['<entry name="vpn"><network>', '<entry name="vpn"><enable-user-identification>yes</enable-user-identification><network>']]), 'user corp\\alice'),
    onPanos('schedule', (text) => edit(panosRule(text, [['<action>', '<schedule>office</schedule>\n              <action>']]),
      [['<service>\n          <entry name="tcp-22">', '<schedule><entry name="office"><schedule-type><recurring><daily><member>09:00-17:00</member></daily></recurring></schedule-type></entry></schedule>\n          <service>\n          <entry name="tcp-22">']]), 'schedule office'),
  ]],
  // An ASA access list has no application match.
  ['office.asa.cfg', [
    onAsa('user', asaLine.replace('permit tcp ', 'permit tcp user LOCAL\\alice '), '', 'user LOCAL\\alice'),
    onAsa('schedule', `${asaLine} time-range OFFICE`, 'time-range OFFICE\n periodic daily 09:00 to 17:00\n', 'time range OFFICE'),
  ]],
]);

/**
 * Each sample with BGP added: [the config, a change of the neighbor, a change of the default route's preference].
 */
export const LEARNING = new Map([
  ['office.srx.set', (text) => {
    const base = `${text}set protocols bgp group up type external\nset protocols bgp group up neighbor 203.0.113.1 peer-as 65001\n`;
    return [base, edit(base, [['neighbor 203.0.113.1 peer-as', 'neighbor 203.0.113.4 peer-as']]),
      edit(base, [['next-hop 203.0.113.1\n', 'next-hop 203.0.113.1\nset routing-options static route 0.0.0.0/0 preference 200\n']])];
  }],
  ['office.fortigate.conf', (text) => {
    const base = `${text}config router bgp\n    set as 65000\n    config neighbor\n        edit "203.0.113.1"\n            set remote-as 65001\n        next\n    end\nend\n`;
    return [base, edit(base, [['edit "203.0.113.1"', 'edit "203.0.113.4"']]),
      edit(base, [['set gateway 203.0.113.1\n', 'set gateway 203.0.113.1\n        set distance 200\n']])];
  }],
  ['office.panos.xml', (text) => {
    const base = edit(text, [['<routing-table>', '<protocol><bgp><enable>yes</enable><peer-group><entry name="g"><peer><entry name="p"><peer-address><ip>203.0.113.1</ip></peer-address><peer-as>65001</peer-as></entry></peer></entry></peer-group></bgp></protocol>\n            <routing-table>']]);
    const hop = '<nexthop><ip-address>203.0.113.1</ip-address></nexthop>';
    return [base, edit(base, [['<ip>203.0.113.1</ip>', '<ip>203.0.113.4</ip>']]), edit(base, [[hop, `${hop}<admin-dist>200</admin-dist>`]])];
  }],
  ['office.asa.cfg', (text) => {
    const base = edit(text, [['timeout xlate 3:00:00', 'router bgp 65000\n address-family ipv4 unicast\n  neighbor 203.0.113.1 remote-as 65001\n exit-address-family\ntimeout xlate 3:00:00']]);
    return [base, edit(base, [['neighbor 203.0.113.1 remote-as', 'neighbor 203.0.113.4 remote-as']]),
      edit(base, [['0.0.0.0 0.0.0.0 203.0.113.1 1', '0.0.0.0 0.0.0.0 203.0.113.1 200']])];
  }],
]);

// ---- Shared by the system test files ----

/** SAMEWALL_LONG=1: every place and many more packets. */
export const LONG = process.env.SAMEWALL_LONG === '1';

/** Compare two config texts. */
export const compare = (left, right, mapText = '') => compareFirewalls(readConfig(left), readConfig(right), { mapText });

/** A report as a failure message. */
export const summary = (report) => [report.verdict, report.headline, ...report.blockers, ...report.differences.map((each) => each.text), ...report.unsure.map((each) => each.text)].join('\n');

/** Up to `count` items spread evenly over the list; all of them in the long run. */
export const spread = (list, count) => (LONG ? list : list.filter((_, index) => index % Math.ceil(list.length / count) === 0));
