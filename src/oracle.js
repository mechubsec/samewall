// What one firewall does with one packet, by plain loops. It is the second opinion on evaluate.js, so it
// imports neither that nor sets.js.
//
// The seven numbered decisions of Task 2 in the plan apply. Where they leave something open, this is the rule.
// evaluate.js must do the same.
//
// Links
//  a. A row with no link on this side, or a disabled one, neither receives nor sends. As ingress: drop. As egress
//     (settled, forced or taken from packet.egress): drop, checked after same-link.
//     A packet of an IP version the ingress link does not carry is dropped after destination NAT and the own-address
//     check: untranslated traffic to the firewall itself is 'self' whatever the link carries. One that would be
//     translated or forwarded is dropped; carries null makes that the condition carriesCondition() of model.js.
//  b. A route (static or connected) out of a disabled link does not exist. 'drop' routes always do.
// Route lookup
//  c. Longest prefix, then lowest preference. If the routes left over name different links (or a link and
//     'drop'), the egress is unknown. If they name one link with different next hops, it is settled and nextHop
//     is the distinct next hops, sorted and joined by ',' ('-' for none; null if that is all there is).
//  d. learnsRoutes: the egress is unknown unless a connected subnet holds the destination.
//     steersTraffic: unknown for every destination. forcesOut beats both.
//  e. Every unknown lookup has a reason key, `${why} over ${base}`.
//     why: every cause that applies, joined by ' ', in this order: `steering ${steersTraffic.key}` if it steers
//     (with an empty key `steering ${side}!`); 'learned' if rule d applies to learnsRoutes; 'tie',
//     with the firewall's tieKey (JSON text, spaces escaped) behind it when there is one.
//     base: the same lookup with steering and learning off: 'drop' (a drop route or no route);
//     `${row id} ${nextHop ?? '-'}` for one link, with nextHop as in rule c; or for a tie the distinct
//     `${row id} ${nextHop ?? '-'}` and 'drop' of the tied routes, one per route, sorted as strings, joined by ','.
//     When 'learned' is one of the causes, base is learnedBase() of model.js: it adds the prefix length and the
//     distance of the best static route, and tells no route from a discard route.
//  f. An unknown egress is packet.egress, with nextHop null, and egressReason is its reason key. egressReason
//     is null when the egress is settled or the packet never gets to the step 4 lookup. It stays set when the
//     packet is then dropped or is same-link.
//  g. The original-destination lookup (originalOut, outView 'original') is the same lookup on the untranslated
//     address; forcesOut plays no part. 'drop' or no route is in no list. When it is unknown, packet.egress is
//     not used: a list holds the link when, for one of its row ids, the variable
//     variableName(side, 'rule', { key: `original egress ${reason} ${row id}`, shared: true }) is true.
//     It does not set egressReason. It is asked only when a list is not 'any' and everything else about the
//     rule already matched.
// NAT
//  h. An unread rule (dnat, stage or snat) matches when unreadVariable(side, 'match', ...) is true, and by
//     nothing else: not its in, out, families or match. It translates or permits when the 'action' variable is true.
//  i. A matching snat rule that is unread and does not "act" leaves the source unchanged and ends the search.
//     A matching dnat rule ends the search whether or not it translates.
//  j. A dnat rule "translated" the packet when it matched (and acts), its family is the packet's, and the
//     original destination lies in a piece of its map, even a piece that changes nothing. Only then do its ports
//     pieces apply, and only for protocols 6, 17 and 132. Match.dnat and decision 3 use this meaning.
//     forcesOut applies when the rule matched and acts, translated or not.
//  k. "Step 2 changed the packet" (condition place 'translated destination') means address or port differ.
// Source translation
//  l. A result equal to the original source is ''.
//  m. A mapped rule uses the first piece holding the source; no piece: unchanged.
//  n. egress-address on a dynamicAddress link: 'dynamic address of <row id>', followed by ' or <address>' when the
//     link also lists one of the family (the flag does not say which family is dynamic). With neither:
//     'no address on <row id>'. A pool with no range of the packet's family: 'no address in the pool'.
// Result
//  o. drop, self and same-link have egress null, nextHop null, zero offsets and source ''.
//  p. rule: the rule of the first stage that dropped, else the stage-0 rule that permitted; null for 'otherwise'
//     and for anything decided before the stages. dnat: the first matching dnat rule, translating or not.
//     snat: the matching snat rule, null when rule.snat was used.

import { widthOf } from './ip.js';
import { PORT_PROTOCOLS, carriesCondition, learnedBase, sourceText, unreadVariable, variableName } from './model.js';

const inList = (list, name) => list === 'any' || list.includes(name);

/**
 * The outcome of one packet. packet.ingress and packet.egress are row ids; linkIds maps link names to them.
 * @returns {{outcome: import('./model.js').Outcome, egressReason: string|null, rule: string|null, dnat: string|null, snat: string|null}}
 */
export function outcomeOf(firewall, side, linkIds, packet) {
  const { family } = packet;
  const linkAt = (id) => firewall.links.find((link) => linkIds.get(link.name) === id);
  const holds = (place, condition) => packet.conditions.get(variableName(side, place, condition)) === true;
  const unreadHolds = (rule, what) => packet.conditions.get(unreadVariable(side, what, rule, linkIds, firewall)) === true;
  const acts = (rule) => rule.unread.length === 0 || unreadHolds(rule, 'action');

  const ingressLink = linkAt(packet.ingress);
  const ingressName = ingressLink?.name;
  const result = { egressReason: null, rule: null, dnat: null, snat: null };
  const done = (kind, extra = {}) => ({
    outcome: { kind, egress: null, nextHop: null, destination: { offset: 0n, portOffset: 0 }, source: '', ...extra },
    ...result,
  });
  if (!ingressLink?.enabled) return done('drop');

  // The packet as dnat leaves it.
  let destination = packet.destination;
  let destinationPort = packet.destinationPort;
  let translatedBy = null;
  let forcesOut = null;
  const changed = () => destination !== packet.destination || destinationPort !== packet.destinationPort;

  const addressMatches = (wanted, address, place) => {
    const hit = wanted.ranges.some((range) => range.family === family && range.low <= address && address <= range.high)
      || wanted.conditions.some((condition) => holds(place, condition));
    return hit !== wanted.negated;
  };

  const termMatches = (term, port) => {
    if (term.protocol !== 'any' && term.protocol !== packet.protocol) return false;
    if (term.sourcePorts && (packet.sourcePort < term.sourcePorts[0] || packet.sourcePort > term.sourcePorts[1])) return false;
    if (term.destinationPorts && (port < term.destinationPorts[0] || port > term.destinationPorts[1])) return false;
    if (!term.icmp) return true;
    if (term.icmp.type !== Math.floor(port / 256)) return false;
    return term.icmp.code === null || term.icmp.code === port % 256;
  };

  const matches = (match) => {
    if (!match.families.includes(family)) return false;
    if (match.dnat === 'none' && translatedBy !== null) return false;
    if (Array.isArray(match.dnat) && !match.dnat.includes(translatedBy)) return false;
    const translatedView = match.destinationView === 'translated';
    const address = translatedView ? destination : packet.destination;
    const port = translatedView ? destinationPort : packet.destinationPort;
    const place = translatedView && changed() ? 'translated destination' : 'destination';
    if (!addressMatches(match.source, packet.source, 'source')) return false;
    if (!addressMatches(match.destination, address, place)) return false;
    const { terms, conditions, negated } = match.services;
    const service = terms.some((term) => termMatches(term, port)) || conditions.some((condition) => holds('rule', condition));
    if (service === negated) return false;
    return match.conditions.every((list) => list.some((condition) => holds('rule', condition)));
  };

  // Longest prefix, then lowest preference. Returns {out, nextHop} with out a link name or 'drop',
  // or {reason} when the egress is unknown.
  const lookup = (address) => {
    const holdsAddress = (prefix) => {
      if (prefix.family !== family) return false;
      const hostBits = BigInt(widthOf(family) - prefix.length);
      return address >> hostBits === prefix.value >> hostBits;
    };
    const candidates = [];
    for (const link of firewall.links) {
      if (!link.enabled) continue;
      for (const prefix of link.addresses) {
        if (holdsAddress(prefix)) candidates.push({ length: prefix.length, preference: 0, out: link.name, nextHop: null });
      }
    }
    const learned = firewall.learnsRoutes.yes && candidates.length === 0;
    for (const route of firewall.routes) {
      const usable = route.out === 'drop' || firewall.links.some((link) => link.name === route.out && link.enabled);
      if (usable && holdsAddress(route.prefix)) candidates.push({ length: route.prefix.length, preference: route.preference, out: route.out, nextHop: route.nextHop });
    }
    const length = Math.max(...candidates.map((each) => each.length));
    const longest = candidates.filter((each) => each.length === length);
    const preference = Math.min(...longest.map((each) => each.preference));
    const best = longest.filter((each) => each.preference === preference);

    // What the table itself says. It is part of the reason, so that unknown egresses over different tables differ.
    const out = best[0]?.out ?? 'drop';
    const tie = best.some((each) => each.out !== out);
    const hops = [...new Set(best.map((each) => each.nextHop ?? '-'))].sort().join(',');
    const spell = (each) => (each.out === 'drop' ? 'drop' : `${linkIds.get(each.out)} ${each.nextHop ?? '-'}`);
    let base = out === 'drop' ? 'drop' : `${linkIds.get(out)} ${hops}`;
    if (tie) base = [...new Set(best.map(spell))].sort().join(',');

    const { steersTraffic } = firewall;
    const why = [];
    if (steersTraffic.yes) why.push(`steering ${steersTraffic.key || `${side}!`}`);
    if (learned) why.push('learned');
    if (tie) why.push(firewall.tieKey ? `tie ${JSON.stringify(firewall.tieKey).split(' ').join('\\u0020')}` : 'tie');
    if (learned) base = learnedBase(firewall, base, best[0] ? { ...best[0], family } : null);
    if (why.length) return { reason: `${why.join(' ')} over ${base}` };
    return { out, nextHop: out === 'drop' || hops === '-' ? null : hops };
  };

  const originalOutMatches = (list) => {
    if (list === 'any') return true;
    const route = lookup(packet.destination);
    if (!route.reason) return list.includes(route.out);
    return list.some((name) => holds('rule', { key: `original egress ${route.reason} ${linkIds.get(name)}`, shared: true }));
  };

  // Decisions 1 and 2.
  const dnat = firewall.dnat.find((rule) => (rule.unread.length > 0
    ? unreadHolds(rule, 'match')
    : rule.family === family && inList(rule.in, ingressName) && matches(rule.match) && originalOutMatches(rule.originalOut)));
  if (dnat) {
    result.dnat = dnat.name;
    if (acts(dnat)) {
      forcesOut = dnat.forcesOut;
      const holding = (pieces, value) => pieces.find((piece) => piece.low <= value && value <= piece.high);
      const piece = dnat.family === family ? holding(dnat.map, packet.destination) : undefined;
      if (piece) {
        translatedBy = dnat.name;
        destination = piece.toLow + (packet.destination - piece.low);
        const port = BigInt(packet.destinationPort);
        const portPiece = PORT_PROTOCOLS.has(packet.protocol) ? holding(dnat.ports, port) : undefined;
        if (portPiece) destinationPort = Number(portPiece.toLow + (port - portPiece.low));
      }
    }
  }

  // Decision 3.
  const isOwn = firewall.links.some((link) => link.enabled
    && link.addresses.some((each) => each.family === family && each.value === destination));
  if (translatedBy === null && isOwn) return done('self');

  // Only now what the link carries: whether it takes packets to the firewall itself is not compared.
  const carried = ingressLink.carries?.[family];
  if (carried === false || (carried === null && !holds('rule', carriesCondition(firewall.vendor, family, packet.ingress)))) return done('drop');

  // Decision 4.
  const route = forcesOut === null ? lookup(destination) : { out: forcesOut, nextHop: null };
  result.egressReason = route.reason ?? null;
  if (route.out === 'drop') return done('drop');
  const egress = route.reason ? packet.egress : linkIds.get(route.out);

  // Decision 5.
  if (egress === packet.ingress) return done('same-link');
  const egressLink = linkAt(egress);
  if (!egressLink?.enabled) return done('drop');
  const egressName = egressLink.name;

  // Decision 6.
  let first = null; // the stage-0 rule that permitted
  for (const [index, stage] of firewall.stages.entries()) {
    const rule = stage.rules.find((each) => (each.unread.length > 0
      ? unreadHolds(each, 'match')
      : inList(each.in, ingressName) && inList(each.out, egressName) && matches(each.match)));
    const permits = rule
      ? (rule.unread.length > 0 ? unreadHolds(rule, 'action') : rule.action === 'permit')
      : stage.otherwise.find((each) => inList(each.in, ingressName) && inList(each.out, egressName)).action === 'permit';
    if (!permits) {
      result.rule = rule?.name ?? null;
      return done('drop');
    }
    if (index === 0) first = rule ?? null;
  }
  result.rule = first?.name ?? null;

  // Decision 7.
  let translation = first?.snat ?? null;
  if (!translation) {
    const snat = firewall.snat.find((rule) => (rule.unread.length > 0
      ? unreadHolds(rule, 'match')
      : inList(rule.in, ingressName) && matches(rule.match)
        && (rule.outView === 'final' ? inList(rule.out, egressName) : originalOutMatches(rule.out))));
    if (snat) {
      result.snat = snat.name;
      if (acts(snat)) translation = snat.to;
    }
  }

  const single = (value) => sourceText([{ family, low: value, high: value }]);
  const translatedSource = () => {
    if (!translation || translation.kind === 'none') return '';
    if (translation.kind === 'pool') {
      const ranges = translation.ranges.filter((range) => range.family === family);
      return ranges.length > 0 ? sourceText(ranges) : 'no address in the pool';
    }
    if (translation.kind === 'mapped') {
      const piece = translation.map.find((each) => each.low <= packet.source && packet.source <= each.high);
      return piece ? single(piece.toLow + (packet.source - piece.low)) : '';
    }
    const primary = egressLink.addresses.find((address) => address.family === family);
    if (egressLink.dynamicAddress) return `dynamic address of ${egress}${primary ? ` or ${single(primary.value)}` : ''}`;
    return primary ? single(primary.value) : `no address on ${egress}`;
  };
  const source = translatedSource();

  return done('forward', {
    egress,
    nextHop: route.reason ? null : route.nextHop,
    destination: { offset: destination - packet.destination, portOffset: destinationPort - packet.destinationPort },
    source: source === single(packet.source) ? '' : source,
  });
}
