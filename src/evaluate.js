// Turns one firewall into disjoint packet sets, one per outcome. It follows the rules in the header of
// oracle.js, as amended for egress reasons, and shares no code with it so that each can catch the other's mistakes.
// Everything is in original packet coordinates: what a rule says about translated fields is shifted back.

import { parseIp, rangeOf, widthOf } from './ip.js';
import { PORT_PROTOCOLS, carriesCondition, learnedBase, outcomeKey, sourceText, unreadVariable, variableName } from './model.js';

const BLOCK_LIMIT = 1000;
const ICMP = { 4: 1, 6: 58 };

/**
 * Cut a one-to-one piece into blocks aligned both before and after translation.
 * @returns {{low: bigint, toLow: bigint, bits: number}[]|null} null: more than 1,000 blocks
 */
export function alignedBlocks({ low, high, toLow }, width) {
  const blocks = [];
  for (let at = low; at <= high;) {
    const to = toLow + (at - low);
    let bits = 0;
    while (bits < width) {
      const size = 1n << BigInt(bits + 1);
      if (at % size !== 0n || to % size !== 0n || at + size - 1n > high) break;
      bits++;
    }
    if (blocks.length === BLOCK_LIMIT) return null;
    blocks.push({ low: at, toLow: to, bits });
    at += 1n << BigInt(bits);
  }
  return blocks;
}

/**
 * A destination NAT rule that would need too many blocks becomes unread, so that evaluate and the oracle
 * are both given a model in which it is unsettled.
 */
export function withinLimits(firewall) {
  const fits = (rule) => [[rule.map, widthOf(rule.family)], [rule.ports, 16]].every(([pieces, width]) => {
    let total = 0;
    for (const piece of pieces) {
      const blocks = alignedBlocks(piece, width);
      if (!blocks) return false;
      total += blocks.length;
    }
    return total <= BLOCK_LIMIT;
  });
  if (firewall.dnat.every(fits)) return firewall;
  const dnat = firewall.dnat.map((rule) => (fits(rule) ? rule : {
    ...rule,
    map: [],
    ports: [],
    unread: [...rule.unread, { line: rule.lines[0] ?? 0, text: `${rule.name}: the address mapping has too many parts`, key: `too many parts ${rule.name}`, shared: false }],
  }));
  return { ...firewall, dnat };
}

/**
 * The packet sets of one firewall for one IP version.
 * Outcome sources of one-to-one translations are '+<offset>'; compare.js turns them into addresses where needed.
 * egressUnknown holds, per reason key, the packets whose final egress the config does not settle.
 * explain(set) yields the first-match decisions for the packets of that set only.
 */
export function evaluate(sets, firewall, side, linkTable, family) {
  const { EMPTY, ALL, and, or, minus } = sets;
  const width = widthOf(family);
  const limit = 1n << BigInt(width);
  const ids = side === 'left' ? linkTable.leftId : linkTable.rightId;
  const linkById = new Map(firewall.links.filter((link) => ids.has(link.name)).map((link) => [ids.get(link.name), link]));
  const labels = new Map();
  const assumptions = new Map();
  const reals = new Map(); // name -> every condition behind it is real and shared

  const is = (field, value) => sets.range(field, value, value);
  const not = (set) => minus(ALL, set);
  const anyOf = (list) => sets.any(list);
  const all = (list) => list.reduce((set, each) => and(set, each), ALL);
  const inList = (list, name) => list === 'any' || list.includes(name);

  const variable = (place, condition) => {
    const name = variableName(side, place, condition);
    labels.set(name, condition.label);
    reals.set(name, reals.get(name) !== false && condition.shared && condition.real === true);
    if (condition.assumption && condition.shared) assumptions.set(name, condition.label);
    return sets.variable(name);
  };
  const unreadSet = (rule, what) => cached(rule, () => new Map()).get(what) ?? (() => {
    const name = unreadVariable(side, what, rule, ids, firewall);
    labels.set(name, `a rule that was not fully understood (${rule.unread.map((entry) => `line ${entry.line}: ${entry.text}`).join('; ')})`);
    const set = sets.variable(name);
    cache.get(rule).set(what, set);
    return set;
  })();

  // Ranges above the address width belong to the other IP version.
  const addressRange = (field, low, high) => (low < limit ? sets.range(field, low, high < limit ? high : limit - 1n) : EMPTY);
  const prefixSet = (field, prefix) => {
    const { low, high } = rangeOf(prefix);
    return sets.range(field, low, high);
  };

  // The packets that exist. Ingress: link pairs only. Egress: any row, used when a lookup is unknown.
  const rowSet = (field, rows) => anyOf(rows.map((row) => is(field, row.id)));
  const ported = anyOf([...PORT_PROTOCOLS].map((protocol) => is('protocol', protocol)));
  const icmp = is('protocol', ICMP[family]);
  const portless = minus(not(or(ported, icmp)), is('protocol', ICMP[family === 4 ? 6 : 4]));
  const domain = all([
    rowSet('ingress', linkTable.rows.filter((row) => row.left !== null && row.right !== null)),
    rowSet('egress', linkTable.rows),
    anyOf([ported, and(icmp, is('sourcePort', 0)), all([portless, is('sourcePort', 0), is('destinationPort', 0)])]),
  ]);
  const enabled = [...linkById].filter(([, link]) => link.enabled);
  const ingressUp = anyOf(enabled.map(([id]) => is('ingress', id)));
  // Up, and taking packets of this IP version.
  const ingressLive = anyOf(enabled.map(([id, link]) => {
    const carried = link.carries?.[family];
    if (carried === false) return EMPTY;
    if (carried !== null) return is('ingress', id);
    return and(is('ingress', id), variable('rule', carriesCondition(firewall.vendor, family, id, link.name)));
  }));

  // Each distinct address or service list is built once.
  const signatures = new WeakMap();
  const signature = (value) => {
    let text = signatures.get(value);
    if (text === undefined) {
      text = JSON.stringify(value, (key, each) => (typeof each === 'bigint' ? String(each) : key === 'lines' ? undefined : each));
      signatures.set(value, text);
    }
    return text;
  };
  const cache = new Map();
  const cached = (key, build) => {
    let set = cache.get(key);
    if (set === undefined) {
      set = build();
      cache.set(key, set);
    }
    return set;
  };

  const addressSet = (field, addresses, place) => cached(`${field}|${place}|${signature(addresses)}`, () => {
    const hit = anyOf([
      ...addresses.ranges.filter((each) => each.family === family).map((each) => sets.range(field, each.low, each.high)),
      ...addresses.conditions.map((condition) => variable(place, condition)),
    ]);
    return addresses.negated ? not(hit) : hit;
  });

  const termSet = (term) => {
    const parts = [];
    if (term.protocol !== 'any') parts.push(is('protocol', term.protocol));
    if (term.sourcePorts) parts.push(sets.range('sourcePort', ...term.sourcePorts));
    if (term.destinationPorts) parts.push(sets.range('destinationPort', ...term.destinationPorts));
    if (term.icmp) {
      const { type, code } = term.icmp;
      if (type < 0 || type > 255 || (code !== null && (code < 0 || code > 255))) return EMPTY;
      parts.push(sets.range('destinationPort', type * 256 + (code ?? 0), type * 256 + (code ?? 255)));
    }
    return all(parts);
  };
  const serviceSet = (services) => cached(`services|${signature(services)}`, () => {
    const hit = anyOf([...services.terms.map(termSet), ...services.conditions.map((condition) => variable('rule', condition))]);
    return services.negated ? not(hit) : hit;
  });

  // ---- Route lookup, as a partition of the values of one address field ----

  const candidates = [];
  const connected = [];
  for (const link of firewall.links) {
    if (!link.enabled) continue;
    for (const prefix of link.addresses) {
      if (prefix.family !== family) continue;
      connected.push(prefix);
      candidates.push({ prefix, preference: 0, out: link.name, nextHop: null });
    }
  }
  const live = new Set(firewall.links.filter((link) => link.enabled).map((link) => link.name));
  for (const route of firewall.routes) {
    if (route.family === family && (route.out === 'drop' || live.has(route.out))) candidates.push(route);
  }

  const byPrefix = new Map();
  for (const each of candidates) {
    const key = `${each.prefix.length} ${rangeOf(each.prefix).low}`;
    const held = byPrefix.get(key);
    if (!held || each.preference < held[0].preference) byPrefix.set(key, [each]);
    else if (each.preference === held[0].preference) held.push(each);
  }
  // What the table gives for one prefix, with steering and learning switched off.
  // One word of the reason, so no spaces. A tie is only the same as one that shares traffic the same way.
  const tieWord = firewall.tieKey ? `tie ${JSON.stringify(firewall.tieKey).replaceAll(' ', '\\u0020')}` : 'tie';
  // learnedText is the same with what decides whether a learned route would win.
  const baseOf = (best) => {
    const base = tableSays(best);
    return { ...base, learnedText: learnedBase(firewall, base.text, { length: best[0].prefix.length, preference: best[0].preference, family }) };
  };
  const tableSays = (best) => {
    if (best.every((each) => each.out === 'drop')) return { text: 'drop', kind: 'drop' };
    const items = (list) => [...new Set(list.map((each) => (each.out === 'drop' ? 'drop' : `${ids.get(each.out)} ${each.nextHop ?? '-'}`)))].sort();
    if (best.some((each) => each.out !== best[0].out)) return { text: items(best).join(','), kind: 'tie' };
    const hops = [...new Set(best.map((each) => each.nextHop ?? '-'))].sort().join(',');
    const id = ids.get(best[0].out);
    // shared: several winners on one link. The link is settled, how they share the traffic is not in the outcome.
    return { text: `${id} ${hops}`, kind: 'settled', id, nextHop: hops === '-' ? null : hops, shared: hops.includes(',') };
  };
  const byLength = new Map();
  for (const best of byPrefix.values()) {
    const { length } = best[0].prefix;
    if (!byLength.has(length)) byLength.set(length, []);
    byLength.get(length).push({ prefix: best[0].prefix, base: baseOf(best) });
  }

  const lookups = new Map();
  /** @returns {{kind: 'settled'|'drop'|'unknown', id?: number, nextHop?: string|null, reason?: string, set: number}[]} */
  const lookup = (field) => {
    if (lookups.has(field)) return lookups.get(field);
    const bases = new Map(); // both texts of a base -> {base, sets}
    const textsOf = (base) => `${base.text}|${base.learnedText}`;
    const add = (base, set) => {
      if (set === EMPTY) return;
      if (!bases.has(textsOf(base))) bases.set(textsOf(base), { base, sets: [] });
      bases.get(textsOf(base)).sets.push(set);
    };
    let covered = EMPTY;
    for (const length of [...byLength.keys()].sort((a, b) => b - a)) {
      const groups = new Map();
      for (const { prefix, base } of byLength.get(length)) {
        if (!groups.has(textsOf(base))) groups.set(textsOf(base), { base, list: [] });
        groups.get(textsOf(base)).list.push(prefixSet(field, prefix));
      }
      const unions = [...groups.values()].map(({ base, list }) => ({ base, set: anyOf(list) }));
      for (const { base, set } of unions) add(base, minus(set, covered));
      covered = or(covered, anyOf(unions.map((each) => each.set)));
    }
    add({ text: 'drop', learnedText: 'no route', kind: 'drop' }, not(covered));

    const near = anyOf(connected.map((prefix) => prefixSet(field, prefix)));
    const steering = firewall.steersTraffic.yes ? `steering ${firewall.steersTraffic.key || `${side}!`}` : null;
    const classes = [];
    for (const { base, sets: list } of bases.values()) {
      const set = anyOf(list);
      // Outside the connected subnets a side that learns routes has one cause more.
      const beyond = firewall.learnsRoutes.yes ? minus(set, near) : EMPTY;
      for (const [part, learned] of [[minus(set, beyond), false], [beyond, true]]) {
        if (part === EMPTY) continue;
        const why = [steering, learned && 'learned', base.kind === 'tie' && tieWord].filter(Boolean);
        if (why.length) classes.push({ kind: 'unknown', reason: `${why.join(' ')} over ${learned ? base.learnedText : base.text}`, set: part, shared: base.shared });
        else classes.push({ kind: base.kind, id: base.id, nextHop: base.nextHop, set: part, shared: base.shared });
      }
    }
    lookups.set(field, classes);
    return classes;
  };

  /** Original destinations whose route, before any translation, is one of the listed links. */
  const originalList = (list) => {
    if (list === 'any') return ALL;
    const wanted = list.map((name) => ids.get(name)).filter((id) => id !== undefined);
    return cached(`original|${wanted.join(' ')}`, () => anyOf(lookup('destination').map((each) => {
      if (each.kind === 'settled') return wanted.includes(each.id) ? each.set : EMPTY;
      if (each.kind === 'drop') return EMPTY;
      return and(each.set, anyOf(wanted.map((id) => variable('rule', {
        key: `original egress ${each.reason} ${id}`, shared: true,
        label: `whether the untranslated address routes to ${linkById.get(id)?.name ?? `link ${id}`}`,
      }))));
    })));
  };

  const ingressSet = (list) => (list === 'any' ? ALL : cached(`in|${list.join(' ')}`, () => anyOf(list.filter((name) => ids.has(name)).map((name) => is('ingress', ids.get(name))))));

  // ---- Destination NAT: the branches a packet can take ----

  const unchanged = { to: null, bits: 0, portTo: null, portBits: 0, offset: 0n, portOffset: 0, translatedBy: null };
  const newBranch = (extra) => ({ ...unchanged, dnat: null, forcesOut: null, ...extra, matched: new Map() });

  /** A set built over translated fields, as a set of original packets. */
  const shiftBack = (set, branch) => {
    let result = set;
    if (branch.to !== null) result = sets.shift(result, 'destination', branch.to, branch.bits);
    if (branch.portTo !== null) result = sets.shift(result, 'destinationPort', branch.portTo, branch.portBits);
    return result;
  };

  /** What a rule's match says about packets of one branch, without its ingress and egress links. */
  const matchSet = (match, branch) => {
    let set = branch.matched.get(match);
    if (set !== undefined) return set;
    const wanted = match.dnat === 'either'
      || (match.dnat === 'none' ? branch.translatedBy === null : match.dnat.includes(branch.translatedBy));
    if (!wanted || !match.families.includes(family)) set = EMPTY;
    else {
      const translated = match.destinationView === 'translated';
      const changed = translated && (branch.offset !== 0n || branch.portOffset !== 0);
      let destination = addressSet('destination', match.destination, changed ? 'translated destination' : 'destination');
      let services = serviceSet(match.services);
      if (translated) {
        destination = shiftBack(destination, branch);
        services = shiftBack(services, branch);
      }
      set = and(destination, addressSet('source', match.source, 'source'));
      set = and(set, services);
      for (const list of match.conditions) set = and(set, anyOf(list.map((condition) => variable('rule', condition))));
    }
    branch.matched.set(match, set);
    return set;
  };

  const blocksOfPieces = (pieces, bitsWide) => pieces.map((piece) => ({ piece, blocks: alignedBlocks(piece, bitsWide) }));

  /** Split packets by the destination NAT rule they hit: [[packets, branch]]. */
  const dnatBranches = (region) => {
    const found = [];
    let remaining = region;
    const plain = new Map(); // untranslated packets, by rule and forced link
    const keep = (set, name, forcesOut) => {
      if (set === EMPTY) return;
      const key = JSON.stringify([name, forcesOut]);
      if (!plain.has(key)) plain.set(key, { sets: [], name, forcesOut });
      plain.get(key).sets.push(set);
    };
    const untouched = newBranch();
    for (const rule of firewall.dnat) {
      if (remaining === EMPTY) break;
      let matched;
      if (rule.unread.length > 0) matched = unreadSet(rule, 'match');
      else if (rule.family !== family) continue;
      else matched = and(and(matchSet(rule.match, untouched), ingressSet(rule.in)), originalList(rule.originalOut));
      const hit = and(remaining, matched);
      if (hit === EMPTY) continue;
      remaining = minus(remaining, hit);
      const acting = rule.unread.length > 0 ? and(hit, unreadSet(rule, 'action')) : hit;
      keep(minus(hit, acting), rule.name, null);
      let rest = acting;
      if (rule.family === family) {
        for (const { piece, blocks } of blocksOfPieces(rule.map, width)) {
          const held = and(rest, sets.range('destination', piece.low, piece.high));
          if (held === EMPTY) continue;
          rest = minus(rest, held);
          for (const block of blocks) {
            let inBlock = and(held, sets.range('destination', block.low, block.low + (1n << BigInt(block.bits)) - 1n));
            if (inBlock === EMPTY) continue;
            const address = { to: block.toLow, bits: block.bits, offset: block.toLow - block.low, translatedBy: rule.name, dnat: rule.name, forcesOut: rule.forcesOut };
            for (const port of blocksOfPieces(rule.ports, 16)) {
              const ofPort = and(and(inBlock, ported), sets.range('destinationPort', port.piece.low, port.piece.high));
              if (ofPort === EMPTY) continue;
              inBlock = minus(inBlock, ofPort);
              for (const portBlock of port.blocks) {
                const low = Number(portBlock.low);
                const part = and(ofPort, sets.range('destinationPort', low, low + 2 ** portBlock.bits - 1));
                if (part !== EMPTY) found.push([part, newBranch({ ...address, portTo: portBlock.toLow, portBits: portBlock.bits, portOffset: Number(portBlock.toLow - portBlock.low) })]);
              }
            }
            if (inBlock !== EMPTY) found.push([inBlock, newBranch(address)]);
          }
        }
      }
      keep(rest, rule.name, rule.forcesOut);
    }
    keep(remaining, null, null);
    for (const { sets: list, name, forcesOut } of plain.values()) found.push([anyOf(list), newBranch({ dnat: name, forcesOut })]);
    return found;
  };

  // ---- First match ----

  /**
   * entries: {matched, parts: [[label, set, info]]}, in order. Each part of a matched packet gets a label.
   * detailed: yield every entry's share in order. Otherwise one share per label, combined by halves, which
   * keeps the intermediate sets far smaller than adding one rule after another.
   */
  function* firstMatch(entries, region, detailed) {
    if (detailed) {
      let remaining = region;
      for (const entry of entries) {
        if (remaining === EMPTY) return;
        const hit = and(remaining, entry.matched);
        if (hit === EMPTY) continue;
        remaining = minus(remaining, hit);
        for (const [label, when, info] of entry.parts) {
          const set = and(hit, when);
          if (set !== EMPTY) yield { label, set, info };
        }
      }
      return;
    }
    const halves = (from, to) => {
      if (to - from === 1) {
        const { matched, parts } = entries[from];
        return { matched, labelled: new Map(parts.map(([label, when, info]) => [label, { set: and(matched, when), info }])) };
      }
      const middle = (from + to) >> 1;
      const first = halves(from, middle);
      const second = halves(middle, to);
      for (const [label, { set, info }] of second.labelled) {
        const late = minus(set, first.matched);
        const held = first.labelled.get(label);
        if (held) held.set = or(held.set, late);
        else first.labelled.set(label, { set: late, info });
      }
      first.matched = or(first.matched, second.matched);
      return first;
    };
    if (entries.length === 0 || region === EMPTY) return;
    for (const [label, { set, info }] of halves(0, entries.length).labelled) {
      const share = and(region, set);
      if (share !== EMPTY) yield { label, set: share, info };
    }
  }

  // Rules that cannot touch the region are left out before any set is combined with it.
  const reaches = (region, matched) => matched !== EMPTY && and(region, matched) !== EMPTY;

  let offset = 0;
  const stages = firewall.stages.map((stage) => {
    const first = offset;
    offset += stage.rules.length;
    return { ...stage, first };
  });

  const stageEntries = (stage, egressName, branch, region, isFirst) => {
    const entries = [];
    stage.rules.forEach((rule, i) => {
      const unread = rule.unread.length > 0;
      if (!unread && !inList(rule.out, egressName)) return;
      const matched = unread ? unreadSet(rule, 'match') : and(matchSet(rule.match, branch), ingressSet(rule.in));
      if (!reaches(region, matched)) return;
      const info = { rule: rule.name, ruleIndex: stage.first + i, reason: 'rule', translation: isFirst ? rule.snat : null };
      const permit = `permit ${isFirst && rule.snat ? signature(rule.snat) : ''}`;
      let parts;
      if (unread) {
        const permits = unreadSet(rule, 'action');
        parts = [[permit, permits, { ...info, permit: true }], ['drop', not(permits), { ...info, permit: false }]];
      } else parts = [[rule.action === 'permit' ? permit : 'drop', ALL, { ...info, permit: rule.action === 'permit' }]];
      entries.push({ matched, parts });
    });
    for (const each of stage.otherwise) {
      if (!inList(each.out, egressName)) continue;
      const permit = each.action === 'permit';
      const info = { rule: null, ruleIndex: null, reason: 'default', translation: null, permit };
      entries.push({ matched: ingressSet(each.in), parts: [[permit ? 'permit ' : 'drop', ALL, info]] });
    }
    return entries;
  };

  // ---- Source translation ----

  /** [[packets, source text, the translation's text]] for one translation on one egress link. */
  const translate = (set, translation, egressId) => {
    if (!translation || translation.kind === 'none') return [[set, '', '']];
    if (translation.kind === 'mapped') {
      const shares = [];
      let rest = set;
      for (const piece of translation.map) {
        const held = and(rest, addressRange('source', piece.low, piece.high));
        if (held === EMPTY) continue;
        rest = minus(rest, held);
        const shift = piece.toLow - piece.low;
        const text = shift === 0n ? '' : `+${shift}`;
        shares.push([held, text, text]);
      }
      if (rest !== EMPTY) shares.push([rest, '', '']);
      return shares;
    }
    let text;
    if (translation.kind === 'pool') {
      const ranges = translation.ranges.filter((range) => range.family === family);
      text = ranges.length > 0 ? sourceText(ranges) : 'no address in the pool';
    } else {
      const link = linkById.get(egressId);
      const primary = link.addresses.find((address) => address.family === family);
      const own = primary ? sourceText([{ family, low: primary.value, high: primary.value }]) : null;
      if (link.dynamicAddress) text = `dynamic address of ${egressId}${own ? ` or ${own}` : ''}`;
      else text = own ?? `no address on ${egressId}`;
    }
    // A packet that already has the one resulting address is not changed.
    const single = parseIp(text);
    if (!single) return [[set, text, text]];
    const already = and(set, is('source', single.value));
    return [[already, '', text], [minus(set, already), text, text]].filter(([share]) => share !== EMPTY);
  };

  function* sourceNat(set, egressName, branch, detailed) {
    const entries = [];
    for (const rule of firewall.snat) {
      const unread = rule.unread.length > 0;
      let matched;
      if (unread) matched = unreadSet(rule, 'match');
      else {
        if (rule.outView === 'final' && !inList(rule.out, egressName)) continue;
        matched = and(matchSet(rule.match, branch), ingressSet(rule.in));
        if (rule.outView === 'original') matched = and(matched, originalList(rule.out));
      }
      if (!reaches(set, matched)) continue;
      const info = { snat: rule.name, translation: rule.to };
      const label = signature(rule.to);
      if (unread) {
        const acts = unreadSet(rule, 'action');
        entries.push({ matched, parts: [[label, acts, info], ['', not(acts), { ...info, translation: null }]] });
      } else entries.push({ matched, parts: [[label, ALL, info]] });
    }
    let rest = set;
    for (const share of firstMatch(entries, set, detailed)) {
      rest = minus(rest, share.set);
      yield { set: share.set, ...share.info };
    }
    if (rest !== EMPTY) yield { set: rest, snat: null, translation: null };
  }

  // ---- The seven decisions ----

  const same = { offset: 0n, portOffset: 0 };
  const ownAddresses = anyOf(firewall.links.filter((link) => link.enabled)
    .flatMap((link) => link.addresses.filter((each) => each.family === family).map((each) => is('destination', each.value))));

  /** Every decision about the packets of region. Unknown-egress packets are reported to onUnknown. */
  function* run(region, detailed, onUnknown, onShared) {
    const leaf = (set, kind, reason, extra = {}) => ({
      set, rule: null, ruleIndex: null, path: [], dnat: null, snat: null, reason, reasonKey: null, via: null, hop: null, translation: same, ...extra,
      outcome: { kind, egress: null, nextHop: null, destination: same, source: '', ...extra.outcome },
    });
    const inside = and(region, domain);
    const dead = minus(inside, ingressUp);
    if (dead !== EMPTY) yield leaf(dead, 'drop', 'no-route');

    for (const [packets, branch] of dnatBranches(and(inside, ingressUp))) {
      const moved = { offset: branch.offset, portOffset: branch.portOffset };
      const base = { dnat: branch.dnat, translation: moved };
      let rest = packets;
      if (branch.translatedBy === null) {
        const self = and(rest, ownAddresses);
        if (self !== EMPTY) yield leaf(self, 'self', 'self', base);
        rest = minus(rest, self);
      }
      const refused = minus(rest, ingressLive);
      if (refused !== EMPTY) yield leaf(refused, 'drop', 'not-carried', base);
      rest = and(rest, ingressLive);
      if (rest === EMPTY) continue;

      const classes = branch.forcesOut === null
        ? lookup('destination').map((each) => ({ ...each, set: shiftBack(each.set, { ...branch, portTo: null }) }))
        : [{ kind: 'settled', id: ids.get(branch.forcesOut), nextHop: null, set: ALL }];
      const byEgress = new Map(); // row id -> [{set, hop, reasonKey}]
      const via = (id, entry) => {
        if (entry.set === EMPTY) return;
        if (!byEgress.has(id)) byEgress.set(id, []);
        byEgress.get(id).push(entry);
      };
      for (const each of classes) {
        const part = and(rest, each.set);
        if (part === EMPTY) continue;
        if (each.shared) onShared?.(part);
        if (each.kind === 'drop') yield leaf(part, 'drop', 'no-route', base);
        else if (each.kind === 'settled') via(each.id, { set: part, hop: each.nextHop, reasonKey: null });
        else {
          onUnknown?.(each.reason, part);
          for (const row of linkTable.rows) via(row.id, { set: and(part, is('egress', row.id)), hop: null, reasonKey: each.reason });
        }
      }

      for (const [egressId, list] of byEgress) {
        let part = anyOf(list.map((entry) => entry.set));
        const link = linkById.get(egressId);
        // Attribution needs the reason key, so a detailed run keeps unknown egress apart from settled.
        const groups = detailed ? list : [{ set: part, reasonKey: null, hop: null }];
        for (const group of groups) {
          part = group.set;
          const at = { ...base, via: egressId, reasonKey: group.reasonKey, hop: group.hop };
          const back = and(part, is('ingress', egressId));
          if (back !== EMPTY) yield leaf(back, 'same-link', 'same-link', at);
          part = minus(part, back);
          if (part === EMPTY) continue;
          if (!link?.enabled) {
            yield leaf(part, 'drop', 'no-route', at);
            continue;
          }
          for (const share of firstMatch(stageEntries(stages[0], link.name, branch, part, true), part, detailed)) {
            const { rule, ruleIndex, reason, translation, permit } = share.info;
            // path: what decided in each stage the packet got to, one entry per stage.
            const decided = { ...at, rule, ruleIndex, path: [{ rule, ruleIndex }] };
            if (!permit) {
              yield leaf(share.set, 'drop', reason, decided);
              continue;
            }
            // A detailed run keeps the paths apart; a combined one only needs what passed.
            let passed = [{ set: share.set, path: decided.path }];
            for (const stage of stages.slice(1)) {
              const next = [];
              for (const piece of passed) {
                for (const later of firstMatch(stageEntries(stage, link.name, branch, piece.set, false), piece.set, detailed)) {
                  const step = { rule: later.info.rule, ruleIndex: later.info.ruleIndex };
                  const path = [...piece.path, step];
                  if (!later.info.permit) yield leaf(later.set, 'drop', later.info.reason, { ...at, ...step, path });
                  else if (detailed || !next.length) next.push({ set: later.set, path });
                  else next[0].set = or(next[0].set, later.set);
                }
              }
              passed = next;
            }
            const chosen = passed.flatMap((piece) => [...(translation ? [{ set: piece.set, snat: null, translation }] : sourceNat(piece.set, link.name, branch, detailed))]
              .map((nat) => ({ ...nat, path: piece.path })));
            for (const nat of chosen) {
              for (const [translated, source, nominal] of translate(nat.set, nat.translation, egressId)) {
                // A combined run has merged the next hops, so they are split here.
                const hops = detailed ? [group] : list;
                for (const entry of hops) {
                  const set = and(translated, entry.set);
                  if (set === EMPTY) continue;
                  yield leaf(set, 'forward', reason, {
                    ...decided, path: nat.path, snat: nat.snat, hop: entry.hop, nominal,
                    outcome: { egress: egressId, nextHop: entry.hop, destination: moved, source },
                  });
                }
              }
            }
          }
        }
      }
    }
  }

  const byKey = new Map();
  const unknown = new Map();
  let shared = EMPTY; // packets that several routes to one link carry
  const onUnknown = (reason, set) => unknown.set(reason, or(unknown.get(reason) ?? EMPTY, set));
  for (const each of run(ALL, false, onUnknown, (set) => { shared = or(shared, set); })) {
    const key = outcomeKey(each.outcome);
    if (!byKey.has(key)) byKey.set(key, { outcome: each.outcome, list: [] });
    byKey.get(key).list.push(each.set);
  }

  // Sources the routes put behind the ingress link; anything unsettled counts.
  // With no route and no address at all (virtual wires), every address that can be a source counts.
  const placesSources = firewall.learnsRoutes.yes || firewall.routes.length > 0 || firewall.links.some((link) => link.addresses.length > 0);
  const hosts = (family === 4 ? ['1.0.0.0', '223.255.255.255'] : ['2000::', 'febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff']).map((each) => parseIp(each).value);
  const likelySources = () => (placesSources ? anyOf(lookup('source').map((each) => {
    if (each.kind === 'settled') return and(is('ingress', each.id), each.set);
    return each.kind === 'drop' ? EMPTY : each.set;
  })) : sets.range('source', ...hosts));

  return {
    outcomes: [...byKey].map(([key, { outcome, list }]) => ({ key, outcome, set: anyOf(list) })),
    egressUnknown: [...unknown].map(([key, set]) => ({ key, set })),
    shared,
    assumptions,
    reals,
    labels,
    domain,
    likelySources,
    explain: (set) => run(set, true),
  };
}
