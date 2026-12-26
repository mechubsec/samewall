// The contract between the readers, the evaluator, the oracle and the report.
// A reader turns config text into a Firewall. Everything after that reads only this shape.

import { formatRange, widthOf } from './ip.js';

/**
 * @typedef {{family: 4|6, low: bigint, high: bigint}} Range  inclusive
 *
 * @typedef {object} Condition  a yes/no question a packet header cannot answer
 * @property {string} key  identity. Two shared conditions with the same key are the same question.
 *   Put everything the meaning depends on in the key. Start it with the vendor name when it must
 *   not match across vendors: "panos:user:corp\\staff", "fortigate:geography:US".
 *   Names that work across vendors: "fqdn:updates.example.com", "app:ssl", "schedule:<content>".
 * @property {string} label  for people: 'application ssl'
 * @property {boolean} shared  false: belongs to this side only and never equals anything on the other
 * @property {boolean} assumption  true: sharing it between two different vendors is an assumption
 * @property {number[]} lines
 * @property {boolean} [real]  true for some traffic and false for other, independent of the others (application, user, FQDN, geography,
 *   feed, URL category, recurring schedule). Never for something this tool does not know.
 *
 * @typedef {{ranges: Range[], conditions: Condition[], negated: boolean}} Addresses
 *   matches when the address is in any range or any condition is true; negated flips the whole
 *
 * @typedef {object} Term
 * @property {number|'any'} protocol
 * @property {[number, number]|null} sourcePorts
 * @property {[number, number]|null} destinationPorts  only with protocol 6, 17 or 132
 * @property {{type: number, code: number|null}|null} icmp  only with protocol 1 or 58
 *
 * @typedef {{terms: Term[], conditions: Condition[], negated: boolean}} Services
 *
 * @typedef {object} Match  every part must match
 * @property {(4|6)[]} families  IP versions this can match at all
 * @property {Addresses} source
 * @property {Addresses} destination
 * @property {'original'|'translated'} destinationView  which destination address and port it sees
 * @property {'either'|'none'|string[]} dnat  packets with any, no, or one of the named dnat rules
 * @property {Services} services  its destination ports follow destinationView too
 * @property {Condition[][]} conditions  each inner list is OR, the lists are AND
 *
 * @typedef {{line: number, text: string, key: string, shared: boolean}} Unread
 *   a statement the reader could not use. key follows the rule in the spec, "Statements the reader
 *   does not know": shared only if the same key on the other side guarantees the same meaning.
 *
 * @typedef {object} Rule
 * @property {string} name
 * @property {number[]} lines
 * @property {string[]|'any'} in  link names
 * @property {string[]|'any'} out  link names
 * @property {Match} match
 * @property {'permit'|'drop'} action
 * @property {SourceTranslation|null} snat  only for vendors that set it in the rule; null: use firewall.snat
 * @property {Unread[]} unread  not empty: the rule may match any packet and may do either
 * @property {boolean} [builtIn]  true: not a rule of the config but something the firewall does by itself; not counted for people
 *
 * @typedef {{low: bigint, high: bigint, toLow: bigint}} Piece  low..high becomes toLow onwards, one to one
 *
 * @typedef {object} DestinationRule
 * @property {string} name
 * @property {number[]} lines
 * @property {string[]|'any'} in
 * @property {string[]|'any'} originalOut  links the untranslated destination routes to
 * @property {Match} match  destinationView is 'original', dnat is 'either'
 * @property {4|6} family
 * @property {Piece[]} map  destination addresses; empty: the rule matches and translates nothing.
 *   To change only the port, list a piece that maps the address to itself.
 * @property {Piece[]} ports  destination ports; empty: unchanged
 * @property {string|null} forcesOut  link name
 * @property {Unread[]} unread
 *
 * @typedef {object} SourceTranslation
 * @property {'none'|'egress-address'|'pool'|'mapped'} kind
 * @property {Range[]} ranges  for 'pool'
 * @property {Piece[]} map  for 'mapped'
 *
 * @typedef {object} SourceRule
 * @property {string} name
 * @property {number[]} lines
 * @property {string[]|'any'} in
 * @property {string[]|'any'} out
 * @property {'final'|'original'} outView
 * @property {Match} match
 * @property {SourceTranslation} to
 * @property {Unread[]} unread
 *
 * @typedef {object} Link
 * @property {string} name
 * @property {string|null} zone  display only
 * @property {'port'|'tunnel'} kind
 * @property {{family: 4|6, value: bigint, length: number}[]} addresses  first of each family is primary
 * @property {boolean} dynamicAddress  DHCP, PPPoE or negotiated
 * @property {boolean} enabled
 * @property {{key: string, vlan: number|null, lines: number[]}} [attachment]  key: the text of everything that decides which
 *   wire and VLAN the link hangs on; never shown. vlan: null when untagged or not certain.
 * @property {{4?: boolean|null, 6?: boolean|null}} [carries]  false: packets of this IP version that arrive on the link are
 *   dropped. null: not settled, so a condition. A missing value means true.
 * @property {number[]} lines
 *
 * @typedef {object} Route  connected routes are NOT listed; they follow from link addresses
 * @property {4|6} family
 * @property {{family: 4|6, value: bigint, length: number}} prefix
 * @property {string|'drop'} out  link name. A next hop is resolved to its link by the reader.
 * @property {string|null} nextHop  address text, null for a route out of a tunnel or interface
 * @property {number} preference  lower wins between equal prefixes
 * @property {number[]} lines
 *
 * @typedef {object} Firewall
 * @property {'srx'|'fortigate'|'panos'|'asa'} vendor
 * @property {string} name
 * @property {Link[]} links
 * @property {Route[]} routes
 * @property {{yes: boolean, why: string, key?: string, lines?: number[], byLease?: boolean}} learnsRoutes  byLease: a route comes by
 *   DHCP, PPPoE or router advertisement. key: the whole config but what surely cannot
 *   change what is learned (rules, NAT, objects, logging, remarks), starting with the vendor; '' when nothing is learned. A missing key never equals another.
 * @property {{yes: boolean, why: string, key: string, lines: number[]}} steersTraffic  key: normalized text
 * @property {string} [tieKey]  everything that decides how equal routes share traffic, starting with the vendor; never shown
 * @property {DestinationRule[]} dnat  first match wins
 * @property {{rules: Rule[], otherwise: {in: string[]|'any', out: string[]|'any', action: 'permit'|'drop'}[]}[]} stages
 *   a packet must pass every stage. otherwise: first match wins, and the last entry covers any to any
 * @property {SourceRule[]} snat  first match wins; no match means no translation
 * @property {(Unread & {scope: 'nat'|'links'|'routes'|'policy'})[]} notUnderstood  outside any rule
 * @property {{what: string, lines: number[]}[]} notCompared
 */

/** Every IPv4 address. */
export const ANY4 = Object.freeze({ family: 4, low: 0n, high: (1n << 32n) - 1n });
/** Every IPv6 address. */
export const ANY6 = Object.freeze({ family: 6, low: 0n, high: (1n << 128n) - 1n });

/** Protocols that have ports. */
export const PORT_PROTOCOLS = new Set([6, 17, 132]);

/** @returns {Addresses} */
export const anyAddress = () => ({ ranges: [ANY4, ANY6], conditions: [], negated: false });

/** @returns {Services} */
export const anyService = () => ({ terms: [{ protocol: 'any', sourcePorts: null, destinationPorts: null, icmp: null }], conditions: [], negated: false });

/** A match for every packet. @returns {Match} */
export const anyMatch = () => ({
  families: [4, 6], source: anyAddress(), destination: anyAddress(), destinationView: 'original', dnat: 'either', services: anyService(), conditions: [],
});

/** @returns {Firewall} */
export const newFirewall = (vendor) => ({
  vendor, name: '', links: [], routes: [],
  learnsRoutes: { yes: false, why: '', key: '', lines: [] }, steersTraffic: { yes: false, why: '', key: '', lines: [] },
  tieKey: '', dnat: [], stages: [], snat: [], notUnderstood: [], notCompared: [],
});

/** Error a reader throws when it cannot read a config at all. contexts: names the user must choose from. */
export class ReaderError extends Error {
  constructor(message, contexts = []) {
    super(message);
    this.name = 'ReaderError';
    this.contexts = contexts;
  }
}

/**
 * The variable a condition stands for.
 * place: 'source', 'destination', 'translated destination' or 'rule'. Use 'destination' for both
 * views when no dnat rule changed the packet, because the two addresses are then the same.
 */
export function variableName(side, place, { key, shared }) {
  return shared ? `${place} ${key}` : `${side}! ${place} ${key}`;
}

/**
 * Variable for an unread rule. what: 'match' or 'action'. The name holds everything in the rule that affects the
 * outcome, so two rules share it only when they are the same whole rule. A one-sided condition anywhere in the
 * rule, like a one-sided unread entry, keeps it to this side.
 */
export function unreadVariable(side, what, rule, linkIds, firewall) {
  let shared = true;
  const sorted = (list) => list.map((each) => JSON.stringify(each)).sort();
  const links = (list) => (list === 'any' ? list : sorted(list.map((name) => linkIds.get(name) ?? null)));
  const conditions = (list) => sorted(list.map((each) => {
    shared &&= each.shared;
    return [each.key, each.shared];
  }));
  const ranges = (list) => sorted(list.map(({ family, low, high }) => [family, String(low), String(high)]));
  // Pieces keep their order: the first one that holds an address wins.
  const pieces = (list) => list.map(({ low, high, toLow }) => [String(low), String(high), String(toLow)]);
  const addresses = (value) => [ranges(value.ranges), conditions(value.conditions), value.negated];
  const match = (value) => [
    sorted(value.families), addresses(value.source), addresses(value.destination), value.destinationView,
    Array.isArray(value.dnat) ? sorted(value.dnat.map((name) => whole(firewall.dnat.find((each) => each.name === name)))) : value.dnat,
    sorted(value.services.terms.map((term) => [term.protocol, term.sourcePorts, term.destinationPorts, term.icmp && [term.icmp.type, term.icmp.code]])),
    conditions(value.services.conditions), value.services.negated, sorted(value.conditions.map(conditions)),
  ];
  const translation = (value) => value && [value.kind, ranges(value.ranges), pieces(value.map)];
  const whole = (each) => {
    shared &&= each.unread.every((entry) => entry.shared);
    // A field that this kind of rule does not have is undefined, which JSON leaves out.
    return {
      unread: each.unread.map((entry) => entry.key).sort(),
      in: links(each.in),
      out: each.out && links(each.out),
      originalOut: each.originalOut && links(each.originalOut),
      outView: each.outView,
      match: match(each.match),
      action: each.action,
      snat: translation(each.snat),
      to: each.to && translation(each.to),
      family: each.family,
      map: each.map && pieces(each.map),
      ports: each.ports && pieces(each.ports),
      forcesOut: each.forcesOut === undefined ? undefined : linkIds.get(each.forcesOut) ?? null,
    };
  };
  const key = `unread ${what} ${JSON.stringify(whole(rule))}`;
  return variableName(side, 'rule', { key, shared });
}

/**
 * @typedef {object} Outcome  what one firewall does with one packet
 * @property {'drop'|'self'|'same-link'|'forward'} kind  self: for the firewall; same-link: leaves by the link it came in on
 * @property {number|null} egress  link id from links.js, forward only
 * @property {string|null} nextHop
 * @property {{offset: bigint, portOffset: number}} destination  translated minus original; zeros when unchanged
 * @property {string} source  '' unchanged, else sourceText()
 */

// Each vendor's whole `preference` for a static route that sets nothing. FortiGate and PAN-OS keep distance * 65536 +
// priority or metric. FortiGate priority is 1 for IPv4 in current releases and 1024 for IPv6.
const DEFAULT_STATIC = { srx: [5], asa: [1], fortigate: [10 * 65536 + 1], panos: [10 * 65536 + 10] };
const DEFAULT_STATIC6 = { ...DEFAULT_STATIC, fortigate: [10 * 65536 + 1024] };

/**
 * The base of a reason key where a learned route could win: what decides it is the prefix length and the rank of
 * the best static route. best is null when there is no route, which is not the same as a discard. All vendors'
 * default static routes beat what routing protocols deliver, so 'default' is shared between vendors. A route
 * learned by DHCP, PPPoE or router advertisement is ranked differently by each, so then nothing is shared.
 * @param {{vendor: string, learnsRoutes: {byLease?: boolean}}} firewall @param {string} base what the table says
 * @param {{length: number, preference: number, family: 4|6}|null} best
 */
export function learnedBase({ vendor, learnsRoutes }, base, best) {
  if (!best) return 'no route';
  const shared = !learnsRoutes.byLease && (best.family === 6 ? DEFAULT_STATIC6 : DEFAULT_STATIC)[vendor].includes(best.preference);
  return `${base} /${best.length} ${shared ? 'default' : `${vendor} ${best.preference}`}`;
}

/** The condition that a link whose `carries` is null stands for: the same question only within one vendor. */
export const carriesCondition = (vendor, family, id, name = `link ${id}`) => ({
  key: `${vendor}:carries ${family} ${id}`, label: `whether ${name} accepts IPv${family}`, shared: true, assumption: false,
});

/** Text for a source translation, equal exactly when the resulting addresses are equal. */
export function sourceText(ranges) {
  const sorted = [...ranges].sort((a, b) => (a.low < b.low ? -1 : a.low > b.low ? 1 : 0));
  const merged = [];
  for (const { family, low, high } of sorted) {
    const last = merged.at(-1);
    if (last && low <= last.high + 1n) last.high = high > last.high ? high : last.high;
    else merged.push({ family, low, high });
  }
  return merged.map(formatRange).join(',');
}

/** Identity of an outcome. Two sides treat a packet the same exactly when the keys are equal. */
export function outcomeKey(outcome) {
  if (outcome.kind !== 'forward') return outcome.kind;
  const { egress, nextHop, destination, source } = outcome;
  return `forward ${egress} ${nextHop ?? '-'} ${destination.offset}:${destination.portOffset} ${source || '-'}`;
}

/** Throw if a reader's result breaks the contract. Returns the firewall. */
export function checkModel(firewall) {
  const fail = (path, why) => { throw new Error(`bad model: ${path} ${why}`); };
  const need = (ok, path, why) => { if (!ok) fail(path, why); };
  const names = new Set();
  const lines = (list, path) => need(Array.isArray(list) && list.every(Number.isInteger), path, 'needs a list of line numbers');
  const links = (list, path) => {
    if (list === 'any') return;
    need(Array.isArray(list), path, "needs 'any' or a list of link names");
    for (const name of list) need(names.has(name), path, `names an unknown link ${name}`);
  };
  const range = ({ family, low, high }, path) => {
    need(family === 4 || family === 6, path, 'has a bad family');
    need(typeof low === 'bigint' && typeof high === 'bigint' && low >= 0n && low <= high && high < 1n << BigInt(widthOf(family)), path, 'has a bad range');
  };
  const pieces = (list, limit, path) => {
    need(Array.isArray(list), path, 'needs a list');
    for (const { low, high, toLow } of list) {
      need([low, high, toLow].every((value) => typeof value === 'bigint') && low >= 0n && low <= high && high < limit && toLow >= 0n && toLow + (high - low) < limit, path, 'has a bad piece');
    }
  };
  const conditions = (list, path) => {
    need(Array.isArray(list), path, 'needs a list');
    for (const each of list) {
      need(typeof each.key === 'string' && each.key !== '' && typeof each.label === 'string' && typeof each.shared === 'boolean' && typeof each.assumption === 'boolean' && ['boolean', 'undefined'].includes(typeof each.real), path, 'has a bad condition');
      lines(each.lines, `${path}.lines`);
    }
  };
  const addresses = (value, path) => {
    need(value && typeof value.negated === 'boolean' && Array.isArray(value.ranges), path, 'is not an address list');
    value.ranges.forEach((each) => range(each, path));
    conditions(value.conditions, path);
  };
  const ports = (value, path) => need(value === null || (value.length === 2 && value.every(Number.isInteger) && value[0] >= 0 && value[0] <= value[1] && value[1] <= 65535), path, 'has bad ports');
  const match = (value, path) => {
    need(Array.isArray(value.families) && value.families.every((family) => family === 4 || family === 6), path, 'has bad families');
    addresses(value.source, `${path}.source`);
    addresses(value.destination, `${path}.destination`);
    need(['original', 'translated'].includes(value.destinationView), path, 'has a bad destinationView');
    need(['either', 'none'].includes(value.dnat) || Array.isArray(value.dnat), path, 'has a bad dnat');
    if (Array.isArray(value.dnat)) for (const name of value.dnat) need(firewall.dnat.some((rule) => rule.name === name), path, `names an unknown dnat rule ${name}`);
    need(typeof value.services.negated === 'boolean', path, 'has bad services');
    for (const term of value.services.terms) {
      need(term.protocol === 'any' || (Number.isInteger(term.protocol) && term.protocol >= 0 && term.protocol <= 255), path, 'has a bad protocol');
      ports(term.sourcePorts, path);
      ports(term.destinationPorts, path);
      need((!term.sourcePorts && !term.destinationPorts) || PORT_PROTOCOLS.has(term.protocol), path, 'has ports on a protocol without ports');
      need(term.icmp === null || ((term.protocol === 1 || term.protocol === 58) && Number.isInteger(term.icmp.type)), path, 'has a bad icmp term');
    }
    conditions(value.services.conditions, `${path}.services`);
    need(Array.isArray(value.conditions), path, 'needs a list of condition lists');
    value.conditions.forEach((list) => conditions(list, `${path}.conditions`));
  };
  const unread = (list, path) => {
    need(Array.isArray(list), path, 'needs an unread list');
    for (const each of list) need(Number.isInteger(each.line) && typeof each.text === 'string' && typeof each.key === 'string' && typeof each.shared === 'boolean', path, 'has a bad unread entry');
  };
  const translation = (value, path) => {
    need(['none', 'egress-address', 'pool', 'mapped'].includes(value.kind), path, 'has a bad kind');
    value.ranges.forEach((each) => range(each, path));
    need(value.kind !== 'pool' || value.ranges.length > 0, path, 'is a pool with no addresses');
    pieces(value.map, 1n << 128n, path);
  };
  const unique = (list, path) => {
    const seen = new Set();
    for (const { name } of list) { need(typeof name === 'string' && !seen.has(name), path, `has a missing or repeated name ${name}`); seen.add(name); }
  };

  need(['srx', 'fortigate', 'panos', 'asa'].includes(firewall.vendor), 'vendor', 'is unknown');
  unique(firewall.links, 'links');
  for (const link of firewall.links) {
    names.add(link.name);
    need(['port', 'tunnel'].includes(link.kind) && typeof link.enabled === 'boolean' && typeof link.dynamicAddress === 'boolean', `link ${link.name}`, 'has bad fields');
    need(link.carries === undefined || [4, 6].every((family) => [true, false, null, undefined].includes(link.carries[family])), `link ${link.name}`, 'has a bad carries');
    lines(link.lines, `link ${link.name}`);
    if (link.attachment === undefined) continue;
    const { key, vlan } = link.attachment;
    need(typeof key === 'string' && (vlan === null || Number.isInteger(vlan)), `link ${link.name}`, 'has a bad attachment');
    lines(link.attachment.lines, `link ${link.name}`);
  }
  firewall.routes.forEach((route, i) => {
    need(route.out === 'drop' || names.has(route.out), `routes[${i}]`, `goes out of an unknown link ${route.out}`);
    need(route.prefix.family === route.family && Number.isFinite(route.preference), `routes[${i}]`, 'has bad fields');
    lines(route.lines, `routes[${i}]`);
  });
  need(firewall.tieKey === undefined || typeof firewall.tieKey === 'string', 'tieKey', 'is not text');
  unique(firewall.dnat, 'dnat');
  for (const rule of firewall.dnat) {
    const path = `dnat ${rule.name}`;
    links(rule.in, path);
    links(rule.originalOut, path);
    match(rule.match, path);
    need(rule.match.destinationView === 'original' && rule.match.dnat === 'either', path, 'must look at the original packet');
    pieces(rule.map, 1n << BigInt(widthOf(rule.family)), path);
    pieces(rule.ports, 65536n, path);
    need(rule.forcesOut === null || names.has(rule.forcesOut), path, 'forces an unknown link');
    unread(rule.unread, path);
    lines(rule.lines, path);
  }
  need(firewall.stages.length > 0, 'stages', 'is empty');
  firewall.stages.forEach((stage, i) => {
    unique(stage.rules, `stages[${i}]`);
    for (const rule of stage.rules) {
      const path = `rule ${rule.name}`;
      links(rule.in, path);
      links(rule.out, path);
      match(rule.match, path);
      need(rule.action === 'permit' || rule.action === 'drop', path, 'has a bad action');
      if (rule.snat) translation(rule.snat, path);
      unread(rule.unread, path);
      lines(rule.lines, path);
    }
    for (const each of stage.otherwise) { links(each.in, `stages[${i}].otherwise`); links(each.out, `stages[${i}].otherwise`); }
    const last = stage.otherwise.at(-1);
    need(last && last.in === 'any' && last.out === 'any', `stages[${i}].otherwise`, 'must end with any to any');
  });
  unique(firewall.snat, 'snat');
  for (const rule of firewall.snat) {
    const path = `snat ${rule.name}`;
    links(rule.in, path);
    links(rule.out, path);
    need(rule.outView === 'final' || rule.outView === 'original', path, 'has a bad outView');
    match(rule.match, path);
    translation(rule.to, path);
    unread(rule.unread, path);
    lines(rule.lines, path);
  }
  unread(firewall.notUnderstood, 'notUnderstood');
  for (const each of firewall.notUnderstood) need(['nat', 'links', 'routes', 'policy'].includes(each.scope), 'notUnderstood', 'has a bad scope');
  firewall.notCompared.forEach((each) => lines(each.lines, 'notCompared'));
  return firewall;
}
