// What one firewall does with one packet, by plain loops. It is the second opinion on evaluate.js, so it
// imports neither that nor sets.js.
//
// The seven numbered decisions of Task 2 in the plan apply. Where they leave something open, this is the rule.
// evaluate.js must do the same.
//
// Links
//  a. A row with no link on this side, or a disabled one, neither receives nor sends. As ingress: drop. As egress
//     (settled, forced or taken from packet.egress): drop, checked after same-link.
//  b. A route (static or connected) out of a disabled link does not exist. 'drop' routes always do.
// Route lookup
//  c. Longest prefix, then lowest preference. If the routes left over name different links (or a link and
//     'drop'), the egress is unknown. If they name one link with different next hops, it is settled and nextHop
//     is the distinct next hops, sorted and joined by ',' ('-' for none; null if that is all there is).
//  d. learnsRoutes: the egress is unknown unless a connected subnet holds the destination.
//     steersTraffic: unknown for every destination. forcesOut beats both.
//  e. An unknown egress is packet.egress, with nextHop null.
//  f. The original-destination lookup (originalOut, outView 'original') is the same lookup on the untranslated
//     address; forcesOut plays no part. 'drop' or no route is in no list. Unknown means packet.egress. It is
//     asked only when a list is not 'any' and everything else about the rule already matched; if it is unknown
//     then, egressUnknown is true even when the final egress is settled.
//  g. egressUnknown is also true when step 4 finds no settled egress, whatever happens to the packet later.
// NAT
//  h. An unread rule (dnat, stage or snat) matches when any of its entries' "match" variables is true, and by
//     nothing else: not its in, out, families or match. It translates or permits when any "action" variable is true.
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
import { PORT_PROTOCOLS, sourceText, variableName } from './model.js';

const inList = (list, name) => list === 'any' || list.includes(name);

/**
 * The outcome of one packet. packet.ingress and packet.egress are row ids; linkIds maps link names to them.
 * @returns {{outcome: import('./model.js').Outcome, egressUnknown: boolean, rule: string|null, dnat: string|null, snat: string|null}}
 */
export function outcomeOf(firewall, side, linkIds, packet) {
  const { family } = packet;
  const linkAt = (id) => firewall.links.find((link) => linkIds.get(link.name) === id);
  const holds = (place, condition) => packet.conditions.get(variableName(side, place, condition)) === true;
  const unreadHolds = (rule, what) => rule.unread.some((entry) => holds('rule', { key: `${entry.key} ${what}`, shared: entry.shared }));
  const acts = (rule) => rule.unread.length === 0 || unreadHolds(rule, 'action');

  const ingressLink = linkAt(packet.ingress);
  const ingressName = ingressLink?.name;
  const result = { egressUnknown: false, rule: null, dnat: null, snat: null };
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

  // Longest prefix, then lowest preference. Returns {unknown}, or {out, nextHop} with out a link name or 'drop'.
  const lookup = (address) => {
    if (firewall.steersTraffic.yes) return { unknown: true };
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
    if (firewall.learnsRoutes.yes && candidates.length === 0) return { unknown: true };
    for (const route of firewall.routes) {
      const usable = route.out === 'drop' || firewall.links.some((link) => link.name === route.out && link.enabled);
      if (usable && holdsAddress(route.prefix)) candidates.push({ length: route.prefix.length, preference: route.preference, out: route.out, nextHop: route.nextHop });
    }
    if (candidates.length === 0) return { out: 'drop', nextHop: null };
    const length = Math.max(...candidates.map((each) => each.length));
    const longest = candidates.filter((each) => each.length === length);
    const preference = Math.min(...longest.map((each) => each.preference));
    const best = longest.filter((each) => each.preference === preference);
    if (best.some((each) => each.out !== best[0].out)) return { unknown: true };
    const nextHops = [...new Set(best.map((each) => each.nextHop ?? '-'))].sort().join(',');
    return { out: best[0].out, nextHop: nextHops === '-' ? null : nextHops };
  };

  const originalOutMatches = (list) => {
    if (list === 'any') return true;
    const route = lookup(packet.destination);
    if (!route.unknown) return list.includes(route.out);
    result.egressUnknown = true;
    return list.includes(linkAt(packet.egress)?.name);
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

  // Decision 4.
  const route = forcesOut === null ? lookup(destination) : { out: forcesOut, nextHop: null };
  if (route.unknown) result.egressUnknown = true;
  if (route.out === 'drop') return done('drop');
  const egress = route.unknown ? packet.egress : linkIds.get(route.out);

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
    nextHop: route.unknown ? null : route.nextHop,
    destination: { offset: destination - packet.destination, portOffset: destinationPort - packet.destinationPort },
    source: source === single(packet.source) ? '' : source,
  });
}
