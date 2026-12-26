// Compares two firewalls and explains the result. The verdict comes from the sets alone; the oracle then
// checks them, and any disagreement stops the run.

import { formatIp, formatRange, parseIp, rangeOf, widthOf } from './ip.js';
import { evaluate, withinLimits } from './evaluate.js';
import { pairLinks, parseMap } from './links.js';
import { PORT_PROTOCOLS, outcomeKey, unreadVariable } from './model.js';
import { outcomeOf } from './oracle.js';
import { lineList } from './report.js';
import { TooLarge, createSets } from './sets.js';

const SIDES = ['left', 'right'];
const CONDITION_LIMIT = 2000;
const DIFFERENCE_LIMIT = 500;
const PAIR_LIMIT = 4000;
const LIST_LIMIT = 8;
const CHECKS = 2000;
const PROTOCOL_NAMES = new Map([[1, 'icmp'], [6, 'tcp'], [17, 'udp'], [58, 'icmp6'], [132, 'sctp']]);
const TOO_LARGE = 'This comparison is too large to finish. No result is given. Try comparing fewer rules or links at a time.';

const protocolName = (number) => PROTOCOL_NAMES.get(number) ?? String(number);
const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
const joined = (list) => (list.length < 3 ? list.join(' and ') : `${list.slice(0, -1).join(', ')} and ${list.at(-1)}`);
const internal = (detail) => new Error(`internal error, do not trust this result: ${detail}`);

/**
 * One-to-one source translation is kept as '+<offset>' so that the same mapping compares as one outcome.
 * Where the other side translates to a single address X, the packets with source X - offset get the text of X,
 * so that the same resulting address always has the same text.
 * @param pieces [{set, outcome}] @param addresses the single addresses (bigint) that either side translates to
 * @returns pieces, split where needed; other properties are kept
 */
export function alignSources(sets, family, pieces, addresses) {
  const limit = 1n << BigInt(widthOf(family));
  return pieces.flatMap((piece) => {
    const { source } = piece.outcome;
    if (!source.startsWith('+')) return [piece];
    const offset = BigInt(source.slice(1));
    const split = [];
    let rest = piece.set;
    for (const address of addresses) {
      const from = address - offset;
      if (from < 0n || from >= limit) continue;
      const set = sets.and(rest, sets.range('source', from, from));
      if (set === sets.EMPTY) continue;
      rest = sets.minus(rest, set);
      split.push({ ...piece, set, outcome: { ...piece.outcome, source: formatIp({ family, value: address }) } });
    }
    if (rest !== sets.EMPTY) split.push({ ...piece, set: rest });
    return split;
  });
}

const singleAddresses = (outcomes) => [...new Set(outcomes.map((each) => parseIp(each.outcome.source)?.value).filter((value) => value !== undefined))];

// A small repeatable generator, so that a failed check can be run again.
const randomFrom = (seed) => {
  let state = seed;
  return (count) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * count);
  };
};

// The spec does not compare traffic that leaves by the link it came in on: against a drop it is no difference.
const isDrop = (outcome) => outcome.kind === 'drop' || outcome.kind === 'same-link';
const comparedKey = (outcome) => (isDrop(outcome) ? 'drop' : outcomeKey(outcome));

/**
 * Compare two firewalls, packet for packet.
 * options.texts: {left, right}, the config texts, only to report which line numbers changed.
 * options.contexts: the user picked one of several contexts of a config.
 * @returns the report described in the plan ("Shared interfaces")
 */
export function compareFirewalls(left, right, options = {}) {
  try {
    return compare(left, right, options);
  } catch (error) {
    if (error instanceof TooLarge || (error instanceof RangeError && /call stack|allocation|maximum size/i.test(error.message))) {
      throw new Error(TOO_LARGE, { cause: error });
    }
    throw error;
  }
}

function compare(left, right, { mapText = '', maxNodes, onProgress = () => {}, texts, contexts = false }) {
  const started = performance.now();
  const map = parseMap(mapText);
  const table = pairLinks(left, right, map.entries);
  const firewalls = { left: withinLimits(left), right: withinLimits(right) };
  const ids = { left: table.leftId, right: table.rightId };
  const rowName = (id) => {
    const row = table.rows[id];
    return row.left && row.right && row.left !== row.right ? `${row.left} / ${row.right}` : row.left ?? row.right;
  };

  const context = { firewalls, ids, table, rowName, assumptions: new Set(), sameLink: null, differences: [], unsure: [], checked: 0, nodes: 0, passes: false, different: false, unsettled: false, cut: { differences: false, unsure: false } };
  for (const family of [4, 6]) {
    onProgress(`Comparing IPv${family}`);
    compareFamily(context, family, maxNodes, onProgress);
  }

  const report = buildReport(context, left, right, map, contexts);
  report.changedLines = report.verdict !== 'different' && left.vendor === right.vendor && texts ? changedLines(texts) : null;
  report.stats = { nodes: context.nodes, milliseconds: Math.round(performance.now() - started) };
  return report;
}

function compareFamily(context, family, maxNodes, onProgress) {
  const { firewalls, ids, table } = context;
  const sets = createSets({ family, ...(maxNodes ? { maxNodes } : {}) });
  const { EMPTY, ALL, and, or, minus } = sets;
  const names = new Set();
  const create = sets.variable;
  sets.variable = (name) => {
    names.add(name);
    if (names.size > CONDITION_LIMIT) throw new Error(`This comparison is too large: more than ${CONDITION_LIMIT} conditions. No result is given.`);
    return create(name);
  };
  const not = (set) => minus(ALL, set);
  const anyOf = (list) => sets.any(list);
  const noEgress = (set) => sets.forSome(set, 'egress');

  const [a, b] = SIDES.map((side) => evaluate(sets, firewalls[side], side, table, family));
  const { domain } = a;
  const addresses = singleAddresses([...a.outcomes, ...b.outcomes]);

  // Outcome sets by key, after the source text rule.
  const keyed = (result) => {
    const byKey = new Map();
    for (const piece of alignSources(sets, family, result.outcomes, addresses)) {
      const key = outcomeKey(piece.outcome);
      const held = byKey.get(key);
      if (held) held.set = or(held.set, piece.set);
      else byKey.set(key, { key, outcome: piece.outcome, set: piece.set });
    }
    return byKey;
  };
  const keys = { left: keyed(a), right: keyed(b) };
  // The same, as they are compared.
  const compared = Object.fromEntries(SIDES.map((side) => {
    const byKey = new Map();
    for (const { outcome, set } of keys[side].values()) {
      const key = comparedKey(outcome);
      byKey.set(key, { key, set: or(byKey.get(key)?.set ?? EMPTY, set) });
    }
    return [side, byKey];
  }));

  // Forwarded out of a link that has no partner on the other side and was not marked as gone.
  const unmapped = (outcome) => outcome.kind === 'forward' && table.rows[outcome.egress].how === null;
  const where = (side, wanted) => anyOf([...keys[side].values()].filter((each) => wanted(each.outcome)).map((each) => each.set));
  const forwards = { left: where('left', (outcome) => outcome.kind === 'forward'), right: where('right', (outcome) => outcome.kind === 'forward') };
  const strays = { left: where('left', unmapped), right: where('right', unmapped) };
  const drops = { left: where('left', isDrop), right: where('right', isDrop) };

  if (and(or(forwards.left, forwards.right), domain) !== EMPTY) context.passes = true;
  if (and(or(and(a.shared, forwards.left), and(b.shared, forwards.right)), domain) !== EMPTY) context.shared = true;

  // Whose egress is unknown, and whether both sides leave it unknown for the same reason.
  const unknown = { left: new Map(a.egressUnknown.map((each) => [each.key, each.set])), right: new Map(b.egressUnknown.map((each) => [each.key, each.set])) };
  const same = anyOf([...unknown.left].map(([key, set]) => and(set, unknown.right.get(key) ?? EMPTY)));
  const anyUnknown = anyOf([...unknown.left.values(), ...unknown.right.values()]);
  const apart = minus(anyUnknown, same);
  const together = minus(domain, apart);

  // The egress link is part of the packet: compare key by key.
  const differs = anyOf([...compared.left.values()].map((each) => minus(and(each.set, together), compared.right.get(each.key)?.set ?? EMPTY)));
  const open = or(and(strays.left, forwards.right), and(strays.right, forwards.left));
  let difference = minus(differs, open);
  let maybe = differs;

  // Where the reasons differ, the two egresses are unrelated: nothing may be read off equal values.
  if (apart !== EMPTY) {
    const may = {};
    const only = {};
    for (const side of SIDES) {
      may[side] = new Map();
      // An unsettled forward has no known egress or next hop, so here a forward is only its translations.
      for (const { outcome, set } of keys[side].values()) {
        const key = outcome.kind === 'forward' ? comparedKey({ ...outcome, egress: null, nextHop: null }) : comparedKey(outcome);
        const possible = noEgress(and(set, apart));
        if (possible !== EMPTY) may[side].set(key, or(may[side].get(key) ?? EMPTY, possible));
      }
      let once = EMPTY;
      let twice = EMPTY;
      for (const set of may[side].values()) {
        twice = or(twice, and(once, set));
        once = or(once, set);
      }
      only[side] = new Map([...may[side]].map(([key, set]) => [key, minus(set, twice)]));
    }
    const shared = [...may.left.keys()].filter((key) => may.right.has(key));
    const sure = anyOf(shared.filter((key) => !key.startsWith('forward')).map((key) => and(only.left.get(key), only.right.get(key))));
    const openApart = or(and(noEgress(and(strays.left, apart)), noEgress(and(forwards.right, apart))), and(noEgress(and(strays.right, apart)), noEgress(and(forwards.left, apart))));
    const disjoint = minus(apart, anyOf(shared.map((key) => and(may.left.get(key), may.right.get(key)))));
    difference = or(difference, and(minus(disjoint, openApart), apart));
    maybe = or(maybe, minus(apart, sure));
  }
  difference = and(difference, domain);
  maybe = and(maybe, domain);

  // Say so where one side sends a packet back and the other drops it.
  const of = (side, kind) => where(side, (outcome) => outcome.kind === kind);
  for (const [side, other] of [['left', 'right'], ['right', 'left']]) {
    const back = of(side, 'same-link');
    const gone = of(other, 'drop');
    if (and(and(back, gone), together) !== EMPTY || and(noEgress(and(back, apart)), noEgress(and(gone, apart))) !== EMPTY) context.sameLink ??= side;
  }

  const certain = sets.forAll(difference, 'conditions');
  const alone = underOneCondition(sets, [a, b], difference, certain, keys);
  const different = anyOf([certain, ...alone.map((each) => each.fields)]);
  const unsure = minus(sets.forSome(maybe, 'conditions'), different);
  if (different !== EMPTY) context.different = true;
  if (unsure !== EMPTY) context.unsettled = true;

  // An assumption counts only when both sides ask the same question.
  for (const [name, label] of a.assumptions) if (b.assumptions.has(name)) context.assumptions.add(label);

  const space = { family, sets, a, b, keys, compared, addresses, unknown, apart, forwards, drops, domain, strays };
  explainDifferences(context, space, and(difference, certain), context.differences, false);
  for (const { mode, part } of alone) explainDifferences(context, space, and(difference, part), context.differences, false, mode);
  explainDifferences(context, space, and(maybe, unsure), context.unsure, true);

  onProgress('Checking the answer');
  const answer = { difference, maybe, together, unknown };
  const checked = testHooks.answer?.(answer, sets) ?? answer;
  checkAnswer(context, { ...space, unknown: checked.unknown }, checked);
  context.nodes += sets.nodeCount();
}

// ---- "Different, when" ----

/**
 * The packets that differ when exactly one real shared condition is true, or none, and every other real one is false,
 * whatever the conditions are that are not real or not shared.
 * @returns {{mode: object, part: number, fields: number}[]} part keeps the conditions it holds under; fields does not
 */
function underOneCondition(sets, results, difference, certain, keys) {
  const { EMPTY, ALL, and, or, minus } = sets;
  const asked = sets.variablesIn(difference);
  const real = asked.filter((name) => results.some((each) => each.reals.has(name)) && results.every((each) => each.reals.get(name) !== false));
  if (!real.length) return [];
  const isReal = new Set(real);
  const known = sets.forAllOf(difference, new Set(asked.filter((name) => !isReal.has(name))));
  const vars = real.map((name) => sets.variable(name));
  let none = ALL;
  let one = EMPTY;
  for (const variable of [...vars].reverse()) {
    one = or(and(one, minus(ALL, variable)), and(none, variable));
    none = and(none, minus(ALL, variable));
  }
  const atMostOne = or(one, none);
  const within = and(known, atMostOne);
  const project = (set) => sets.forSome(set, 'conditions');
  const withoutAny = project(and(within, none));

  // relevant: per condition, the packets for which it changes what happens.
  const relevant = new Map();
  const under = [];
  for (const [i, name] of real.entries()) {
    const cube = and(atMostOne, vars[i]);
    const fields = project(and(within, vars[i]));
    let changed = EMPTY;
    if (and(withoutAny, fields) !== EMPTY) {
      for (const side of SIDES) {
        for (const { set } of keys[side].values()) {
          const [on, off] = [project(and(set, cube)), project(and(set, none))];
          changed = or(changed, or(minus(on, off), minus(off, on)));
        }
      }
    }
    relevant.set(name, or(minus(withoutAny, fields), changed));
    // Where the condition changes nothing, the line about no condition already says it.
    const extra = minus(minus(fields, certain), minus(withoutAny, changed));
    if (extra !== EMPTY) under.push({ name, cube, extra });
  }

  const found = [];
  const unconditional = minus(withoutAny, certain);
  if (unconditional !== EMPTY) found.push({ mode: { none: true, relevant }, part: and(unconditional, none), fields: unconditional });
  if (under.length) {
    found.push({
      mode: { names: under.map((each) => each.name) },
      part: sets.any(under.map((each) => and(each.extra, each.cube))),
      fields: sets.any(under.map((each) => each.extra)),
    });
  }
  return found;
}

// ---- Explaining ----

function explainDifferences(context, space, part, list, isUnsure, mode = null) {
  const { sets, a, b, apart, forwards, drops, domain, family, addresses } = space;
  const { EMPTY, and, minus, or } = sets;
  const which = isUnsure ? 'unsure' : 'differences';
  if (part === EMPTY) return;
  // A list already full from the other address family leaves this part out, and must say so.
  if (list.length >= DIFFERENCE_LIMIT) {
    context.cut[which] = true;
    return;
  }
  const results = { left: a, right: b };
  const groups = new Map();
  let pairs = 0;
  let cut = false;

  const leaves = function* (side, set) {
    for (const leaf of results[side].explain(set)) yield* alignSources(sets, family, [leaf], addresses);
  };

  // Opened first, then closed, then the rest, so that the limit drops the least urgent ones.
  // Outside `apart` both sides have the same egress value; inside it each side has its own, so there
  // "forwards" and "drops" mean for any egress. Opened is dropped to forwarded, never "delivered to the firewall".
  const todo = [];
  // Conditions can put one packet on either side of that line, so an egress value left over from the
  // other case is forgotten first.
  for (const [within, separate] of [[minus(part, apart), false], [and(sets.forSome(and(part, apart), 'egress'), apart), true]]) {
    const any = (set) => (separate ? sets.forSome(and(set, apart), 'egress') : set);
    const opened = and(and(within, any(drops.left)), any(forwards.right));
    const closed = and(and(within, any(drops.right)), any(forwards.left));
    todo.push(['opened', opened, separate], ['closed', closed, separate], ['changed', minus(within, or(opened, closed)), separate]);
  }
  todo.sort((one, other) => ORDER[one[0]] - ORDER[other[0]]);

  for (const [kind, set, separate] of todo) {
    if (set === EMPTY || cut) continue;
    for (const leftLeaf of leaves('left', set)) {
      const reach = separate ? sets.forSome(leftLeaf.set, 'egress') : leftLeaf.set;
      const rest = separate ? and(set, reach) : leftLeaf.set;
      for (const rightLeaf of leaves('right', rest)) {
        const both = separate ? and(and(reach, sets.forSome(rightLeaf.set, 'egress')), set) : rightLeaf.set;
        const identical = comparedKey(leftLeaf.outcome) === comparedKey(rightLeaf.outcome);
        if (both === EMPTY || (identical && !(separate && leftLeaf.outcome.kind === 'forward'))) continue;
        if (kind === 'opened' && !(isDrop(leftLeaf.outcome) && rightLeaf.outcome.kind === 'forward')) continue;
        if (kind === 'closed' && !(leftLeaf.outcome.kind === 'forward' && isDrop(rightLeaf.outcome))) continue;
        pairs++;
        addPair(context, space, groups, { kind, separate, both, left: leftLeaf, right: rightLeaf, isUnsure });
        cut = groups.size >= DIFFERENCE_LIMIT - list.length || pairs >= PAIR_LIMIT;
        if (cut) break;
      }
      if (cut) break;
    }
  }

  // The list must speak for every packet of the part, unless it says that it was cut short.
  const covered = sets.forSome(sets.any([...groups.values()].flatMap((group) => group.sets)), 'egress');
  if (!cut && minus(sets.forSome(part, 'egress'), covered) !== EMPTY) throw internal('the listed differences leave packets out');
  if (cut) context.cut[which] = true;

  const found = [...groups.values()].map((group) => describe(context, space, group, domain, mode));
  list.push(...found);
}

const causeOf = (left, right) => {
  if ((left.outcome.kind === 'self') !== (right.outcome.kind === 'self')) return 'own-address';
  if (left.reason === 'not-carried' || right.reason === 'not-carried') return 'policy';
  if (left.translation.offset !== right.translation.offset || left.translation.portOffset !== right.translation.portOffset) return 'destination-nat';
  if (left.via !== right.via || left.hop !== right.hop || left.reasonKey !== right.reasonKey
    || (left.reason === 'no-route') !== (right.reason === 'no-route') || left.outcome.kind === 'same-link' || right.outcome.kind === 'same-link') return 'route';
  if ((left.outcome.kind === 'drop') !== (right.outcome.kind === 'drop')) return 'policy';
  return 'source-nat';
};

/** What one side does, in words, without the rule's name. */
const detailOf = (context, space, leaf, cause) => {
  const { family } = space;
  if (cause === 'route' && leaf.outcome.kind === 'forward') {
    const link = leaf.reasonKey ? 'a link the config does not settle' : context.rowName(leaf.outcome.egress);
    return `, leaves by ${link}${leaf.outcome.nextHop ? ` via ${leaf.outcome.nextHop.replace(/\d+ /g, '')}` : ''}`;
  }
  if (cause === 'source-nat') {
    const source = leaf.nominal;
    if (source === '') return ', source not changed';
    if (source.startsWith('+')) return `, source moved by ${source.slice(1)} (one to one)`;
    return `, source becomes ${source}`;
  }
  return '';
};

/** Where destination NAT takes a set of packets: every address and port they can end up with. */
const translated = ({ sets, family }, set, { offset, portOffset }) => {
  if (!offset && !portOffset) return ', destination not changed';
  const moved = (field, shift, format) => {
    const { ranges, complete } = sets.values(set, field, LIST_LIMIT);
    const one = ranges.length === 1 && ranges[0][0] === ranges[0][1];
    return `${joined(ranges.map(([low, high]) => format(low + shift, high + shift)))}${complete ? '' : ' and more'}${one ? '' : ', one for one'}`;
  };
  const parts = [];
  if (offset) parts.push(`destination becomes ${moved('destination', offset, (low, high) => formatRange({ family, low, high }))}`);
  if (portOffset) parts.push(`port becomes ${moved('destinationPort', portOffset, (low, high) => (low === high ? `${low}` : `${low}-${high}`))}`);
  return `, ${parts.join(', ')}`;
};

const ORDINAL = ['first', 'second', 'third'];

/**
 * The steps of a packet's path that explain what one side does, against what the other does: the rule that drops;
 * the rule of the stage in which the other side drops; else every rule on the way.
 */
const explaining = (context, side, leaf, other) => {
  if (leaf.outcome.kind === 'drop') return leaf.path.slice(-1);
  const otherSide = side === 'left' ? 'right' : 'left';
  const alike = context.firewalls[side].stages.length === context.firewalls[otherSide].stages.length;
  const step = alike && other.outcome.kind === 'drop' ? leaf.path[other.path.length - 1] : undefined;
  if (step) return [step];
  return leaf.path;
};

/** " in the list with X", for a drop by no rule on a firewall that checks several lists. */
const whichList = (context, space, side, leaf) => {
  const { stages, links } = context.firewalls[side];
  if (stages.length < 2 || !leaf.path.length) return '';
  const nameOf = (id) => links.find((link) => context.ids[side].get(link.name) === id)?.name;
  const from = space.sets.values(leaf.set, 'ingress', 256).ranges.flatMap(([low, high]) => Array.from({ length: high - low + 1 }, (_, i) => nameOf(low + i)));
  const fits = (list, name) => list === 'any' || list.includes(name);
  const index = leaf.path.length - 1;
  const rule = stages[index].rules.find((each) => fits(each.out, nameOf(leaf.via)) && from.every((name) => fits(each.in, name)));
  return rule ? ` in the list with ${rule.name}` : ` in the ${ORDINAL[index] ?? `${index + 1}th`} rule list`;
};

const resultOf = (context, space, side, leaf, steps) => {
  const { family } = space;
  if (leaf.reason === 'not-carried') return `dropped, the interface does not carry IPv${family}`;
  if (leaf.outcome.kind === 'self') return 'delivered to the firewall itself';
  if (leaf.outcome.kind === 'same-link') return 'sent back out of the link it came in on';
  if (leaf.reason === 'no-route') return 'dropped, there is no route or the link is off';
  const allowed = leaf.outcome.kind === 'forward';
  const names = steps.map((step) => step.rule).filter((name) => name !== null);
  if (names.length) return `${allowed ? 'allowed' : 'dropped'} by ${joined(names)}`;
  return allowed ? 'allowed by default' : `dropped, no rule matches${whichList(context, space, side, leaf)}`;
};

function addPair(context, space, groups, pair) {
  const { sets } = space;
  const { kind, left, right, both, isUnsure } = pair;
  const cause = causeOf(left, right);
  const why = isUnsure ? reasonsFor(context, space, pair) : [];
  const sides = {};
  for (const [side, leaf] of [['left', left], ['right', right]]) {
    const steps = explaining(context, side, leaf, side === 'left' ? right : left);
    const step = steps.find((each) => each.ruleIndex !== null);
    sides[side] = {
      result: resultOf(context, space, side, leaf, steps) + detailOf(context, space, leaf, cause),
      rule: step?.rule ?? null,
      ruleIndex: step?.ruleIndex ?? null,
      also: leaf.path.map((each) => each.ruleIndex),
    };
    if (cause === 'destination-nat') sides[side].translation = leaf.translation;
    if (isUnsure) sides[side] = dependsOn(context, space, pair, side) ?? sides[side];
  }
  // A difference in policy belongs to its pair of rules. Any other cause is one thing, however many rules,
  // links or destinations it touches: only what that cause is about tells two of them apart.
  const about = {
    'own-address': (leaf) => leaf.outcome.kind === 'self',
    'destination-nat': (leaf) => [String(leaf.translation.offset), leaf.translation.portOffset],
    // An unsettled egress is one thing, whichever link the packet field stands for.
    route: (leaf) => [isDrop(leaf.outcome) ? 'drop' : leaf.outcome.kind, leaf.reasonKey ? 'open' : leaf.via, leaf.hop, leaf.reason === 'no-route'],
    'source-nat': (leaf) => leaf.nominal,
  };
  const identity = cause === 'policy'
    ? [sides.left.result, sides.right.result, sides.left.also, sides.right.also, left.dnat, right.dnat]
    : [about[cause](left), about[cause](right)];
  const destinations = cause === 'own-address' ? sets.values(both, 'destination', DIFFERENCE_LIMIT).ranges : [null];
  for (const each of destinations) {
    let part = both;
    if (each) part = sets.and(both, sets.range('destination', each[0], each[1]));
    if (part === sets.EMPTY) continue;
    const key = JSON.stringify([kind, cause, why, identity, each && String(each[0])]);
    let group = groups.get(key);
    if (!group) {
      group = { kind, cause, why, isUnsure, sides, separate: pair.separate, sets: [], rules: { left: new Set(), right: new Set() }, pairs: new Set(), effects: new Map(), egress: { left: new Set(), right: new Set() }, byPacketEgress: false };
      groups.set(key, group);
    }
    group.sets.push(part);
    const effect = [comparedKey(left.outcome), comparedKey(right.outcome)];
    group.effects.set(effect.join('\n'), effect);
    // The words shown are those of the first rule. "Dropped" says more than "sent back", which only some links do.
    const rank = (each) => (each.result.startsWith('sent back') ? 1e9 : 0) + (each.ruleIndex ?? 1e6);
    for (const side of SIDES) if (rank(sides[side]) < rank(group.sides[side])) group.sides[side] = sides[side];
    group.pairs.add(`${left.path.map((each) => each.ruleIndex)}|${right.path.map((each) => each.ruleIndex)}`);
    for (const [side, leaf] of [['left', left], ['right', right]]) {
      // For an unsure pair also the rules that take the traffic when the condition does not hold.
      for (const index of [sides[side].ruleIndex, ...leaf.path.map((each) => each.ruleIndex), ...sides[side].also]) if (index !== null) group.rules[side].add(index);
      if (leaf.outcome.kind === 'forward') group.egress[side].add(leaf.outcome.egress);
    }
    // Both sides leave the egress open for the same reason: the report says "if it leaves by".
    if (!pair.separate && left.reasonKey && left.reasonKey === right.reasonKey) group.byPacketEgress = true;
  }
}

/** For an unsure packet: does this side alone already depend on something the packet does not show? */
function dependsOn(context, space, pair, side) {
  const { sets } = space;
  const result = side === 'left' ? space.a : space.b;
  const packets = sets.forSome(pair.both, 'conditions');
  const found = [];
  for (const leaf of result.explain(packets)) {
    found.push(leaf);
    if (found.length > 20) break;
  }
  if (new Set(found.map((leaf) => comparedKey(leaf.outcome))).size < 2) return null;
  const names = [...new Set(found.flatMap((leaf) => sets.variablesIn(leaf.set)))];
  if (!names.length) return null;
  // The rule that asks the question, in whichever stage it is.
  const rules = context.firewalls[side].stages.flatMap((stage) => stage.rules);
  const asks = ({ ruleIndex }) => ruleIndex !== null && (rules[ruleIndex].unread.length > 0 || JSON.stringify(rules[ruleIndex].match, (key, value) => (typeof value === 'bigint' ? '' : value)).includes('"key"'));
  const conditional = found.flatMap((leaf) => leaf.path).find(asks) ?? found.find((leaf) => leaf.rule !== null && sets.variablesIn(leaf.set).length) ?? found[0];
  return {
    result: `depends on ${joined(names.map((name) => labelOf(space, name)))}`, rule: conditional.rule, ruleIndex: conditional.ruleIndex,
    also: found.flatMap((leaf) => leaf.path.map((each) => each.ruleIndex)),
  };
}

const labelOf = (space, name) => space.a.labels.get(name) ?? space.b.labels.get(name) ?? name;

/** A condition's label, saying so when only one config asks about it. */
const labelledBy = (space, name) => {
  const inLeft = space.a.labels.has(name);
  if (inLeft && space.b.labels.has(name)) return labelOf(space, name);
  return `${labelOf(space, name)} (${inLeft ? 'old' : 'new'} config only)`;
};

/** Why one pair of decisions cannot be settled, in words. */
function reasonsFor(context, space, { both, left, right, separate }) {
  const { sets, unknown } = space;
  const why = sets.variablesIn(both).map((name) => labelledBy(space, name));
  if (separate) {
    const reasonOf = (side) => [...unknown[side]].find(([, set]) => sets.and(set, both) !== sets.EMPTY)?.[0] ?? null;
    why.push(reasonWords(reasonOf('left'), reasonOf('right')));
  }
  for (const leaf of [left, right]) {
    const { kind, egress } = leaf.outcome;
    if (kind === 'forward' && context.table.rows[egress].how === null) why.push(`which link is the partner of ${context.rowName(egress)} is not known`);
  }
  return [...new Set(why)];
}

/** The causes in a reason key: see rule e of oracle.js. */
const causesOf = (reason) => {
  if (reason === null) return { steering: '', learned: false, tie: null };
  const why = reason.slice(0, reason.lastIndexOf(' over '));
  const tie = /(^| )tie( "[^ ]*")?$/.exec(why);
  const rest = tie ? why.slice(0, tie.index) : why;
  return { steering: rest.replace(/(^| )learned$/, ''), learned: /(^| )learned$/.test(rest), tie: tie ? tie[2] ?? '' : null };
};

const reasonWords = (left, right) => {
  const [old, fresh] = [causesOf(left), causesOf(right)];
  if (old.steering && fresh.steering) {
    if (old.steering !== fresh.steering) return 'the two sides steer traffic differently';
    if (old.learned !== fresh.learned) return 'routes are learned on one side only';
    return 'the routes below the traffic steering differ';
  }
  if (old.steering) return 'the old side steers traffic';
  if (fresh.steering) return 'the new side steers traffic';
  if (old.learned && fresh.learned) return 'the static routes below the learned ones differ';
  if (old.learned || fresh.learned) return 'routes are learned on one side only';
  if (old.tie !== null && fresh.tie !== null) {
    if (old.tie !== fresh.tie) return 'the two sides share traffic over equal routes differently';
    return 'equal routes leave the link open, and they differ between the sides';
  }
  return `equal routes leave the link open on the ${old.tie !== null ? 'old' : 'new'} side`;
};

/** The services of a set as text, and the set of everything that text names. */
function servicesOf(sets, family, set, domain) {
  const { EMPTY, ALL, and, or, minus } = sets;
  const fields = (each) => ['ingress', 'egress', 'destination', 'source', 'sourcePort'].reduce((result, field) => sets.forSome(result, field), sets.forSome(each, 'conditions'));
  const flat = fields(set);
  const whole = fields(domain);
  if (flat === whole) return { services: ['any'], box: whole, truncated: false };
  const services = [];
  const boxes = [];
  let truncated = false;
  let rest = flat;
  for (const protocol of [6, 17, 132, family === 4 ? 1 : 58]) {
    const one = sets.range('protocol', protocol, protocol);
    const held = and(rest, one);
    if (held === EMPTY) continue;
    rest = minus(rest, held);
    const name = protocolName(protocol);
    const { ranges, complete } = sets.values(held, 'destinationPort', LIST_LIMIT);
    if (!complete) truncated = true;
    for (const [from, to] of ranges) {
      boxes.push(and(one, sets.range('destinationPort', from, to)));
      if (PORT_PROTOCOLS.has(protocol)) {
        services.push(from === 0 && to === 65535 ? `${name} any port` : from === to ? `${name} ${from}` : `${name} ${from}-${to}`);
      } else if (from === 0 && to === 65535) services.push(name);
      else {
        const type = from >> 8;
        const wholeType = from === type * 256 && to === from + 255;
        services.push(from === to ? `${name} type ${type} code ${from & 255}` : wholeType ? `${name} type ${type}` : `${name} type ${type} to ${to >> 8}`);
      }
    }
  }
  if (rest !== EMPTY) {
    const { ranges, complete } = sets.values(rest, 'protocol', LIST_LIMIT);
    const count = ranges.reduce((total, [from, to]) => total + to - from + 1, 0);
    if (complete && count <= LIST_LIMIT) {
      for (const [from, to] of ranges) {
        for (let protocol = from; protocol <= to; protocol++) services.push(`protocol ${protocol}`);
        boxes.push(sets.range('protocol', from, to));
      }
    } else {
      services.push('other protocols');
      boxes.push(ALL);
      truncated = true;
    }
  }
  return { services, box: and(boxes.reduce(or, EMPTY), whole), truncated };
}

const SHOWN_CONDITIONS = 3;

/**
 * The conditions a line must name so that it is true: "when ... applies and ... does not apply".
 * A line marked exact holds for every packet it shows, whatever the conditions it does not name.
 */
function conditionsOf(space, group, set, mode) {
  const { sets, a, b, apart, compared, domain } = space;
  const { EMPTY, ALL, and, minus } = sets;
  const nothing = { phrase: '', when: [], exact: true };
  if (group.isUnsure) return nothing;

  // The packets of the line, and where (packet, conditions) its effect happens.
  const forget = (each) => (group.separate ? sets.forSome(each, 'egress') : each);
  const fields = forget(sets.forSome(set, 'conditions'));
  const under = (side, key) => compared[side].get(key)?.set ?? EMPTY;
  // Where each side takes its own egress, its outcome must be one of the line's whichever link that is.
  const whatever = (side, at) => {
    const keys = new Set([...group.effects.values()].map((pair) => pair[at]));
    const of = (wanted) => forget(and(sets.any([...compared[side].values()].filter((each) => keys.has(each.key) === wanted).map((each) => each.set)), and(apart, domain)));
    return minus(of(true), of(false));
  };
  const effect = group.separate
    ? and(whatever('left', 0), whatever('right', 1))
    : sets.any([...group.effects.values()].map(([old, fresh]) => and(under('left', old), under('right', fresh))));
  if (minus(fields, effect) === EMPTY) return nothing;

  // Under "one real condition", a line's packets hold under one of a few: those are alternatives.
  // Every member has exactly one of them, so they are taken off one by one. Trying each name on each line is far slower.
  const found = new Set();
  for (let rest = mode?.names ? set : EMPTY; rest !== EMPTY;) {
    const { conditions } = sets.pick(rest);
    const name = mode.names.find((each) => conditions.get(each));
    found.add(name);
    rest = minus(rest, sets.variable(name));
  }
  const alternatives = (mode?.names ?? []).filter((name) => found.has(name));
  const either = alternatives.length ? sets.any(alternatives.map((name) => sets.variable(name))) : ALL;

  const literals = sets.variablesIn(and(effect, fields)).filter((name) => !found.has(name)).map((name) => {
    const variable = sets.variable(name);
    if (and(set, variable) === EMPTY) return { name, value: false };
    return { name, value: minus(set, variable) === EMPTY ? true : null };
  });
  const holds = (list) => {
    const cube = list.reduce((result, { name, value }) => {
      if (value === null) return result;
      return and(result, value ? sets.variable(name) : minus(ALL, sets.variable(name)));
    }, either);
    return minus(and(fields, cube), effect) === EMPTY;
  };
  const proven = holds(literals);
  // Leave out what the line does not need. shortcut: not tried above 30, where the line is cut short anyway.
  let needed = literals;
  if (proven && literals.length <= 30) {
    for (const each of [...literals].sort((one, other) => Number(one.value === true) - Number(other.value === true))) {
      const without = needed.filter((other) => other !== each);
      if (holds(without)) needed = without;
    }
  }
  if (proven) needed = needed.filter((each) => each.value !== null);

  // An address condition says which address it was matched against.
  const word = (name, value) => {
    const label = labelledBy(space, name);
    const place = /^(?:(?:left|right)! )?(translated destination|destination|source) /.exec(name)?.[1];
    if (value === null) return { phrase: `depending on ${label}`, entry: `depending on ${label}` };
    if (place) {
      const text = `the ${place} ${value ? 'matches' : 'does not match'} ${label}`;
      return { phrase: text, entry: text };
    }
    return { phrase: `${label} ${value ? 'applies' : 'does not apply'}`, entry: value ? label : `${label} does not apply` };
  };
  const parts = needed.map(({ name, value }) => word(name, value));
  if (alternatives.length) {
    const words = alternatives.map((name) => word(name, true));
    const or = (list) => (list.length < 3 ? list.join(' or ') : `${list.slice(0, -1).join(', ')} or ${list.at(-1)}`);
    const addressed = words.every((each) => each.phrase === each.entry);
    parts.unshift({
      phrase: addressed ? or(words.map((each) => each.phrase)) : `${or(words.map((each) => each.entry))} applies`,
      entry: or(words.map((each) => each.entry)),
    });
  }
  const more = parts.length - SHOWN_CONDITIONS;
  const rest = more > 0 ? [`${more} more condition${more === 1 ? '' : 's'}`] : [];
  const shown = parts.slice(0, SHOWN_CONDITIONS);
  const phrases = [...shown.map((each) => each.phrase), ...rest];
  const real = (name) => [a, b].some((each) => each.reals.has(name)) && [a, b].every((each) => each.reals.get(name) !== false);
  if (!phrases.length) return { ...nothing, exact: proven };
  return {
    phrase: phrases.every((each) => each.startsWith('depending')) ? joined(phrases) : `when ${joined(phrases)}`,
    when: [...shown.map((each) => each.entry), ...rest],
    exact: proven && more <= 0 && needed.every(({ name }) => real(name))
      // "Hosts" would claim every host for every one of the alternatives.
      && new Set(alternatives.map((name) => sets.forSome(and(set, sets.variable(name)), 'conditions'))).size <= 1,
  };
}

function describe(context, space, group, domain, mode) {
  const { sets, family, a, b } = space;
  const { EMPTY, ALL, and, or, any } = sets;
  const set = any(group.sets);
  const full = 1n << BigInt(widthOf(family));
  const values = (field) => sets.values(set, field, LIST_LIMIT);

  const from = sets.values(set, 'ingress', 256).ranges.flatMap(([low, high]) => Array.from({ length: high - low + 1 }, (_, i) => low + i));
  const forwarding = group.kind === 'opened' ? group.egress.right : group.kind === 'closed' ? group.egress.left : new Set([...group.egress.left, ...group.egress.right]);
  const to = [...forwarding].sort((one, other) => one - other);

  let truncated = false;
  const boxes = [any(from.map((id) => sets.range('ingress', id, id)))];
  const listed = (field) => {
    const { ranges, complete } = values(field);
    if (!complete) truncated = true;
    boxes.push(complete ? any(ranges.map(([low, high]) => sets.range(field, low, high))) : EMPTY);
    if (ranges.length === 1 && ranges[0][0] === 0n && ranges[0][1] === full - 1n) return ['any'];
    return ranges.map(([low, high]) => formatRange({ family, low, high }));
  };
  const sources = listed('source');
  const destinations = listed('destination');
  const service = servicesOf(sets, family, set, domain);
  if (service.truncated) truncated = true;
  boxes.push(service.box);
  const projected = sets.forSome(sets.forSome(set, 'conditions'), 'egress');
  const box = sets.forSome(and(boxes.reduce((result, each) => and(result, each), ALL), domain), 'egress');
  let exact = !truncated && projected === box;

  // Sources that the routes place behind the link they arrive on make the better example.
  const likely = or(a.likelySources(), b.likelySources());
  let sample = and(set, likely);
  const unlikelySource = sample === EMPTY;
  if (unlikelySource) sample = set;
  for (const [field, choices] of [['protocol', [6, 17, family === 4 ? 1 : 58]], ['destinationPort', [443, 80, 22, 53]], ['sourcePort', [40000]]]) {
    for (const choice of choices) {
      const narrowed = and(sample, sets.range(field, choice, choice));
      if (narrowed === EMPTY) continue;
      sample = narrowed;
      break;
    }
  }
  // An address a little way into the range reads better than its first one.
  for (const [field, favourite] of [['source', null], ['destination', family === 4 ? '198.51.100.7' : '2001:db8::7']]) {
    const [first] = sets.values(sample, field, 1).ranges;
    const size = first[1] - first[0];
    for (const value of [favourite && parseIp(favourite).value, first[0] + (size < 7n ? size : 7n)]) {
      if (value === null) continue;
      const narrowed = and(sample, sets.range(field, value, value));
      if (narrowed === EMPTY) continue;
      sample = narrowed;
      break;
    }
  }
  const packet = sets.pick(sample);
  checkExample(context, space, sample, packet);

  const nameOf = (id) => context.rowName(id);
  const example = {
    from: nameOf(packet.ingress),
    source: formatIp({ family, value: packet.source }),
    sourcePort: packet.sourcePort,
    protocol: protocolName(packet.protocol),
    destination: formatIp({ family, value: packet.destination }),
    destinationPort: packet.destinationPort,
    to: to.length ? nameOf(to.includes(packet.egress) ? packet.egress : to[0]) : '',
  };

  const sideOf = (side) => {
    const indexes = [...group.rules[side]].sort((one, other) => one - other);
    const rules = context.firewalls[side].stages.flatMap((stage) => stage.rules);
    const { ruleIndex } = group.sides[side];
    return {
      result: group.sides[side].result + (group.sides[side].translation ? translated(space, set, group.sides[side].translation) : ''),
      rule: ruleIndex === null ? null : rules[ruleIndex].name,
      ruleIndex,
      ruleIndexes: indexes,
      lines: ruleIndex === null ? [] : rules[ruleIndex].lines,
    };
  };

  const conditions = conditionsOf(space, group, set, mode);
  const { phrase, when } = conditions;
  exact &&= conditions.exact;

  const difference = {
    kind: group.kind, cause: group.cause, ipVersion: family,
    from: from.map(nameOf), to: to.map(nameOf), sources, destinations, services: service.services,
    exact, truncated, when, example, left: sideOf('left'), right: sideOf('right'),
    unlikelySource, count: group.pairs.size, text: '',
    ...(group.isUnsure ? { why: group.why.length ? group.why : ['the configs do not settle it'] } : {}),
  };
  difference.text = sentence(difference, group.byPacketEgress, phrase);
  return difference;
}

function sentence(difference, byPacketEgress, when) {
  const anyHost = difference.sources[0] === 'any';
  const who = anyHost ? '' : joined(difference.sources);
  const where = difference.destinations[0] === 'any' ? 'any address' : joined(difference.destinations);
  const by = difference.services[0] === 'any' ? 'any service' : joined(difference.services);
  const on = difference.to.length ? (byPacketEgress ? `, if it leaves by ${difference.to.join(' or ')},` : ` on ${joined(difference.to)}`) : '';
  const from = joined(difference.from);
  // "Some" when the lists, read together, name more than what differs.
  const named = `${anyHost ? 'hosts' : `hosts in ${who}`} on ${from}`;
  const hosts = difference.exact ? named : `some ${named}`;
  const Hosts = `${hosts[0].toUpperCase()}${hosts.slice(1)}`;
  if (difference.why) {
    const verb = { opened: 'can newly reach', closed: 'can still reach', changed: 'are treated the same when they reach' }[difference.kind];
    return `Cannot tell whether ${hosts} ${verb} ${where}${on} by ${by}: ${difference.why.join('; ')}.`;
  }
  const only = when ? `, ${when}` : '';
  if (difference.kind === 'opened') return `${Hosts} can now reach ${where}${on} by ${by}${only}.`;
  if (difference.kind === 'closed') return `${Hosts} can no longer reach ${where}${on} by ${by}${only}.`;
  return `${difference.exact ? 'Traffic' : 'Some traffic'} from ${anyHost ? '' : `${who} on `}${from} to ${where}${on} by ${by} is handled differently${only}: before, ${difference.left.result}; now, ${difference.right.result}.`;
}

// ---- Checking the answer with the oracle ----

/** Only the tests set this, to see that a wrong answer is caught. */
export const testHooks = {};

/** The set holding exactly one packet: its fields and the conditions that `within` mentions. */
function pointOf(sets, within, packet, fields) {
  let point = within;
  for (const field of fields) point = sets.and(point, sets.range(field, packet[field], packet[field]));
  return point;
}

const FIELDS = ['ingress', 'protocol', 'destinationPort', 'destination', 'source', 'sourcePort'];

/**
 * The oracle and the sets must give one packet the same outcome and the same egress reason.
 * @returns the oracle's outcome key
 */
function checkPacket(context, space, side, packet) {
  const { sets, keys, unknown, family } = space;
  const oracle = outcomeOf(context.firewalls[side], side, context.ids[side], packet);
  const held = [...keys[side].values()].filter((each) => sets.has(each.set, packet));
  const shown = () => `${side} side, ${formatIp({ family, value: packet.source })} to ${formatIp({ family, value: packet.destination })} protocol ${packet.protocol} port ${packet.destinationPort} on link ${packet.ingress}`;
  if (held.length !== 1) throw internal(`${shown()} is in ${held.length} outcomes`);
  // '+offset' stands for one address per source.
  const { outcome } = held[0];
  const source = outcome.source.startsWith('+') ? formatIp({ family, value: packet.source + BigInt(outcome.source.slice(1)) }) : outcome.source;
  const expected = outcomeKey({ ...outcome, source });
  const actual = outcomeKey(oracle.outcome);
  if (expected !== actual) throw internal(`${shown()} gives "${actual}", the sets say "${expected}"`);
  const reason = [...unknown[side]].find(([, set]) => sets.has(set, packet))?.[0] ?? null;
  // A reason key holds config text, which can be a secret: name where to look instead.
  if (reason !== oracle.egressReason) {
    const { steersTraffic, learnsRoutes } = context.firewalls[side];
    throw internal(`${shown()} has another egress reason than the sets say (${side} side; steering${lineList(steersTraffic.lines)}, learned routes${lineList(learnsRoutes.lines)})`);
  }
  return comparedKey(oracle.outcome);
}

/** Run the example of a difference on both sides. Each side may take its own egress when the reasons differ. */
function checkExample(context, space, sample, packet) {
  const { sets, keys, apart } = space;
  context.checked++;
  for (const side of SIDES) {
    if (!sets.has(apart, packet)) {
      checkPacket(context, space, side, packet);
      continue;
    }
    const point = pointOf(sets, sets.ALL, packet, FIELDS);
    const conditions = sets.variablesIn(sample).concat([...keys[side].values()].flatMap((each) => sets.variablesIn(each.set)));
    const fixed = [...new Set(conditions)].reduce((result, name) => {
      const variable = sets.variable(name);
      return sets.and(result, packet.conditions.get(name) ? variable : sets.not(variable));
    }, point);
    const mine = sets.pick(sets.and(fixed, sets.any([...keys[side].values()].map((each) => each.set))));
    if (!mine) throw internal('an example packet is in no outcome');
    checkPacket(context, space, side, mine);
  }
}

/** Values at and around every boundary the two configs name. */
function boundaries(context, space) {
  const { family, a, b } = space;
  const limit = 1n << BigInt(widthOf(family));
  const sources = new Set([0n, limit - 1n]);
  const destinations = new Set([0n, limit - 1n]);
  const ports = new Set([0, 22, 53, 80, 443, 2048, 65535]);
  const protocols = new Set([1, 6, 17, 47, 58, 132]);
  const near = (set, low, high) => {
    for (const value of [low - 1n, low, high, high + 1n]) if (value >= 0n && value < limit) set.add(value);
  };
  const port = (value) => { if (value >= 0 && value <= 65535) ports.add(value); };
  for (const side of SIDES) {
    const firewall = context.firewalls[side];
    const matches = [...firewall.stages.flatMap((stage) => stage.rules), ...firewall.dnat, ...firewall.snat].map((rule) => rule.match);
    for (const match of matches) {
      for (const [set, list] of [[sources, match.source], [destinations, match.destination]]) {
        for (const range of list.ranges) if (range.family === family) near(set, range.low, range.high);
      }
      for (const term of match.services.terms) {
        if (term.protocol !== 'any') protocols.add(term.protocol);
        for (const range of [term.destinationPorts, term.sourcePorts]) if (range) for (const value of range) [value - 1, value, value + 1].forEach(port);
        if (term.icmp) [-1, 0, 255, 256].forEach((step) => port(term.icmp.type * 256 + step));
      }
    }
    for (const rule of firewall.dnat) {
      for (const piece of rule.map) if (rule.family === family) near(destinations, piece.low, piece.high);
      for (const piece of rule.ports) [piece.low, piece.high].forEach((value) => [-1, 0, 1].forEach((step) => port(Number(value) + step)));
      // Destinations that rules name after translation, taken back to the original address.
      for (const piece of rule.family === family ? rule.map : []) {
        for (const value of [...destinations].slice(0, 500)) {
          if (value >= piece.toLow && value <= piece.toLow + (piece.high - piece.low)) destinations.add(piece.low + (value - piece.toLow));
        }
      }
    }
    for (const rule of firewall.snat) for (const piece of rule.to.map) if (piece.low < limit) near(sources, piece.low, piece.high < limit ? piece.high : limit - 1n);
    const prefixes = [...firewall.routes.map((route) => route.prefix), ...firewall.links.flatMap((link) => link.addresses)];
    for (const prefix of prefixes.filter((each) => each.family === family)) {
      const { low, high } = rangeOf(prefix);
      for (const set of [sources, destinations]) near(set, low, high);
      destinations.add(prefix.value);
    }
  }
  const names = [...new Set([...a.labels.keys(), ...b.labels.keys()])];
  return { sources: [...sources], destinations: [...destinations], ports: [...ports], protocols: [...protocols], names };
}

function checkAnswer(context, space, { difference, maybe, together }) {
  const { family, sets, keys, domain, strays } = space;
  if (domain === sets.EMPTY) return;
  const random = randomFrom(family * 7919);
  const choose = (list) => list[random(list.length)];
  const pools = boundaries(context, space);
  const inbound = context.table.rows.filter((row) => row.left !== null && row.right !== null).map((row) => row.id);

  const check = (packet) => {
    context.checked++;
    const [one, other] = SIDES.map((side) => checkPacket(context, space, side, packet));
    // Where the egress is one packet field, the difference set must say exactly what the two outcomes say.
    if (!sets.has(together, packet)) {
      // Elsewhere each side has its own egress: "no difference" then means one outcome, not a forward, for all of them.
      if (!sets.has(domain, packet) || sets.has(maybe, packet)) return;
      const seen = new Set(context.table.rows.flatMap((row, egress) => SIDES.map((side) => checkPacket(context, space, side, { ...packet, egress }))));
      if (seen.size !== 1 || [...seen][0].startsWith('forward')) throw internal('the difference set does not match the outcomes');
      return;
    }
    if (one === other ? sets.has(maybe, packet) : !sets.has(maybe, packet)) throw internal('the difference set does not match the outcomes');
    if (sets.has(difference, packet) && one === other) throw internal('the difference set holds a packet that does not differ');
    if (one !== other && !sets.has(difference, packet) && !sets.has(strays.left, packet) && !sets.has(strays.right, packet)) {
      throw internal('the difference set misses a packet that differs');
    }
  };

  // Half from the outcome sets, so that rare outcomes are reached.
  const outcomes = SIDES.flatMap((side) => [...keys[side].values()].map((each) => each.set));
  const stride = Math.max(1, Math.ceil(outcomes.length / (CHECKS / 8)));
  const picked = [];
  for (let i = 0; i < outcomes.length; i += stride) picked.push(sets.pick(outcomes[i]));

  // Each family gets half of the packets.
  for (let i = 0; i < CHECKS / 4; i++) {
    const protocol = choose(pools.protocols.filter((each) => each !== (family === 4 ? 58 : 1)));
    const icmp = protocol === 1 || protocol === 58;
    const ported = PORT_PROTOCOLS.has(protocol);
    check({
      family, ingress: choose(inbound), egress: random(context.table.rows.length), protocol,
      destinationPort: ported || icmp ? choose(pools.ports) : 0, sourcePort: ported ? choose(pools.ports) : 0,
      destination: choose(pools.destinations), source: choose(pools.sources),
      conditions: new Map(pools.names.map((name) => [name, random(2) === 1])),
    });
  }
  for (let i = 0; i < CHECKS / 4 && picked.length; i++) {
    // The picked packet, with one field moved to a boundary.
    const base = picked[i % picked.length];
    const field = ['source', 'destination', 'ingress', 'egress'][random(4)];
    const moved = { ...base };
    if (i >= picked.length) {
      moved[field] = field === 'source' ? choose(pools.sources) : field === 'destination' ? choose(pools.destinations)
        : field === 'ingress' ? choose(inbound) : random(context.table.rows.length);
    }
    check(moved);
  }
}

// ---- The report ----

const CHANGED_LIMIT = 50;

/**
 * Line numbers of the lines that one text has more often than the other, spacing aside. Numbers only:
 * a config line can hold a password, and the report may be posted where others read it.
 */
function changedLines(texts) {
  const [old, fresh] = SIDES.map((side) => {
    const lines = new Map();
    String(texts[side]).split(/\r\n?|\n/).forEach((raw, index) => {
      const line = raw.trim().replace(/\s+/g, ' ');
      if (!line) return;
      if (!lines.has(line)) lines.set(line, []);
      lines.get(line).push(index + 1);
    });
    return lines;
  });
  const extra = (mine, theirs) => [...mine].flatMap(([line, numbers]) => numbers.slice(theirs.get(line)?.length ?? 0))
    .sort((one, other) => one - other).slice(0, CHANGED_LIMIT);
  return { left: extra(old, fresh), right: extra(fresh, old) };
}

/** Everything in a firewall that can affect an outcome, with links as row ids and without names or display text. */
function structureOf(firewall, ids) {
  const row = (name) => (name === 'drop' ? name : ids.get(name) ?? null);
  const parts = {
    links: firewall.links.filter((link) => ids.has(link.name))
      .map(({ name, kind, enabled, addresses, dynamicAddress, carries, attachment }) => ({ id: ids.get(name), kind, enabled, addresses, dynamicAddress, carries, attachment }))
      .sort((one, other) => one.id - other.id),
    routes: firewall.routes.map(({ family, prefix, out, nextHop, preference }) => ({ family, prefix, to: row(out), nextHop, preference })),
    learns: [firewall.learnsRoutes.yes, firewall.learnsRoutes.key],
    steers: [firewall.steersTraffic.yes, firewall.steersTraffic.key],
    dnat: firewall.dnat,
    stages: firewall.stages,
    ties: firewall.tieKey ?? '',
    snat: firewall.snat,
  };
  const display = new Set(['name', 'lines', 'label', 'line', 'text', 'assumption']);
  return JSON.stringify(parts, (key, value) => {
    if (display.has(key)) return undefined;
    if (typeof value === 'bigint') return String(value);
    if (['in', 'out', 'originalOut'].includes(key) && Array.isArray(value)) return value.map(row).sort();
    if (key === 'forcesOut' && value !== null) return row(value);
    // match.dnat names dnat rules; the list of rules itself holds objects.
    if (key === 'dnat' && Array.isArray(value) && typeof value[0] === 'string') return value.map((name) => firewall.dnat.findIndex((rule) => rule.name === name)).sort();
    return value;
  });
}

function blockersOf(context, left, right, map) {
  const { table, ids, firewalls } = context;
  const blockers = [];
  if (!table.rows.some((row) => row.left !== null && row.right !== null)) blockers.push('no link of one config is paired with a link of the other, so no traffic was compared');
  for (const problem of map.problems) blockers.push(`line ${problem.line} of the link map is not \`old = new\``);
  blockers.push(...table.problems);
  for (const row of table.rows) {
    if (row.how !== null) continue;
    const [side, word] = row.left !== null ? ['left', 'old'] : ['right', 'new'];
    blockers.push(`link ${row[side]} of the ${word} config has no partner in the other config`);
  }

  // Equal routes to one link leave the egress known, so no reason carries how they share the traffic.
  if (context.shared && (left.tieKey ?? '') !== (right.tieKey ?? '')) blockers.push('the two sides share traffic over equal routes to one link differently');

  // A statement outside any rule, or an unread NAT rule, needs an equal and shared partner on the other side.
  const matched = []; // the old side's entries that have one
  let lonely = false;
  const unmatched = (mine, theirs) => {
    const spare = [...theirs];
    return mine.filter((entry) => {
      const at = entry.shared ? spare.findIndex((other) => other.shared && other.key === entry.key) : -1;
      if (at === -1) return true;
      spare.splice(at, 1);
      return false;
    });
  };
  // Every entry left over gets a blocker. Two of them with one text are named as one statement that differs;
  // the text picks the wording only, never whether something is said.
  const blockAlone = (old, fresh, entryOf, said) => {
    const spare = [...fresh];
    for (const item of old) {
      const { text, key, line } = entryOf(item);
      const at = spare.findIndex((other) => entryOf(other).text === text && entryOf(other).key !== key);
      if (at === -1) blockers.push(said('old', item));
      else blockers.push(`${text} (old line ${line}, new line ${entryOf(spare.splice(at, 1)[0]).line}) is on both sides, but it or something it depends on differs`);
    }
    for (const item of spare) blockers.push(said('new', item));
  };
  const aloneOld = unmatched(left.notUnderstood, right.notUnderstood);
  const aloneNew = unmatched(right.notUnderstood, left.notUnderstood);
  blockAlone(aloneOld, aloneNew, (entry) => entry, (word, { line, text }) => `line ${line} of the ${word} config was not understood: ${text}`);
  if (aloneOld.length || aloneNew.length) lonely = true;
  matched.push(...left.notUnderstood.filter((entry) => !aloneOld.includes(entry)));
  // An unread NAT rule that does nothing would otherwise be invisible in the sets.
  for (const list of ['dnat', 'snat']) {
    const [old, fresh] = SIDES.map((side) => firewalls[side][list].filter((rule) => rule.unread.length > 0)
      .map((rule) => ({ rule, name: unreadVariable(side, 'match', rule, ids[side], firewalls[side]) })));
    const spare = [...fresh];
    const oldAlone = old.filter(({ rule, name }) => {
      const at = spare.findIndex((other) => other.name === name);
      if (at === -1) return true;
      spare.splice(at, 1);
      matched.push(rule.unread[0]);
      return false;
    });
    blockAlone(oldAlone, spare, (item) => item.rule.unread[0], (word, { rule }) => `NAT rule ${rule.name} of the ${word} config was not fully understood (line ${rule.unread[0].line}: ${rule.unread[0].text})`);
    if (oldAlone.length || spare.length) lonely = true;
  }
  // Equal on both sides is not enough: it may act on exactly the traffic that another change touches.
  if (!lonely && matched.length && structureOf(firewalls.left, ids.left) !== structureOf(firewalls.right, ids.right)) {
    for (const { line, text } of matched) blockers.push(`${text} (line ${line}) is the same on both sides, but this tool cannot tell whether it affects the parts that differ`);
  }
  return blockers;
}

/** Addresses that NAT uses inside a connected subnet without owning them: they need proxy ARP. */
function proxyArp(firewall) {
  const found = new Map();
  const look = (address, family, rule) => {
    for (const link of firewall.links) {
      if (!link.enabled || link.addresses.some((each) => each.family === family && each.value === address)) continue;
      const inside = link.addresses.some((each) => {
        const { low, high } = rangeOf(each);
        return each.family === family && address >= low && address <= high;
      });
      if (inside) found.set(`proxy ARP for ${formatIp({ family, value: address })} on ${link.name}`, rule.lines);
    }
  };
  for (const rule of firewall.dnat) for (const piece of rule.map) look(piece.low, rule.family, rule);
  const sources = [...firewall.snat.map((rule) => [rule, rule.to]), ...firewall.stages.flatMap((stage) => stage.rules).filter((rule) => rule.snat).map((rule) => [rule, rule.snat])];
  for (const [rule, translation] of sources) {
    for (const range of translation.kind === 'pool' ? translation.ranges : []) look(range.low, range.family, rule);
  }
  return [...found].map(([what, lines]) => ({ what, lines }));
}

function notComparedOf(context, side, firewall) {
  const list = [...firewall.notCompared, ...proxyArp(firewall)];
  const translations = [...firewall.snat.map((rule) => rule.to), ...firewall.stages.flatMap((stage) => stage.rules).map((rule) => rule.snat)];
  if (translations.some((each) => each && each.kind !== 'none')) list.push({ what: 'whether source NAT keeps the source port', lines: [] });
  for (const row of context.table.rows) {
    if (row.how !== 'gone' || row[side] === null) continue;
    const rules = firewall.stages.flatMap((stage) => stage.rules)
      .filter((rule) => (rule.action === 'permit' || rule.unread.length) && [rule.in, rule.out].some((links) => links === 'any' || links.includes(row[side])));
    list.push({
      what: `traffic arriving on ${row[side]}, which is marked as gone${rules.length ? `; rules that can pass traffic through it: ${rules.map((rule) => rule.name).join(', ')}` : ''}`,
      lines: rules.flatMap((rule) => rule.lines),
    });
  }
  return list.map(({ what, lines }) => ({ side, what, lines }));
}

/**
 * Whether paired links hang on the same port and VLAN. One vendor spells that the same way on both sides; across
 * vendors only the VLAN number compares. The key is config text and is never shown.
 */
function attachments({ table }, left, right) {
  const assumptions = [];
  const lines = { left: [], right: [] };
  let pairs = 0;
  const oneVendor = left.vendor === right.vendor;
  for (const row of table.rows) {
    if (row.left === null || row.right === null) continue;
    const [old, fresh] = [[left, row.left], [right, row.right]].map(([firewall, name]) => firewall.links.find((link) => link.name === name)?.attachment);
    pairs++;
    if (!oneVendor) {
      lines.left.push(...old?.lines ?? []);
      lines.right.push(...fresh?.lines ?? []);
    }
    if (oneVendor ? old?.key === fresh?.key : !(Number.isInteger(old?.vlan) && Number.isInteger(fresh?.vlan) && old.vlan !== fresh.vlan)) continue;
    const where = [['old', old], ['new', fresh]].map(([word, each]) => [word, lineList(each?.lines ?? []).slice(2, -1)])
      .filter(([, list]) => list).map(([word, list]) => `${word} ${list}`);
    assumptions.push(`${row.left} and ${row.right} are the same network, although the port or VLAN is not the same${where.length ? ` (${where.join('; ')})` : ''}`);
  }
  // Across vendors the spelling of a port says nothing, so this is always left open, with or without lines to show.
  const sides = SIDES.filter((side) => lines[side].length);
  const notCompared = oneVendor || !pairs ? [] : (sides.length ? sides : ['left'])
    .map((side) => ({ side, what: 'which port and VLAN each link uses', lines: lines[side] }));
  return { assumptions, notCompared };
}

const ORDER = { opened: 0, closed: 1, changed: 2 };
const spread = (difference) => (difference.services[0] === 'any' ? 1e9 : difference.services.length) * 1000
  + (difference.sources[0] === 'any' || difference.destinations[0] === 'any' ? 999 : difference.sources.length + difference.destinations.length);
const byUrgency = (one, other) => Number(one.unlikelySource) - Number(other.unlikelySource)
  || ORDER[one.kind] - ORDER[other.kind] || spread(other) - spread(one);

function buildReport(context, left, right, map, contexts) {
  const { table, differences, unsure } = context;
  differences.sort(byUrgency);
  unsure.sort(byUrgency);
  const blockers = blockersOf(context, left, right, map);
  const hung = attachments(context, left, right);
  // Names mean one thing within a vendor. What routing protocols deliver is only known equal when the keys are.
  const assumptions = left.vendor === right.vendor ? [] : [...context.assumptions].sort().map((label) => `${label} means the same on both sides`);
  const learnKey = (firewall, side) => firewall.learnsRoutes.key || `${side}!`;
  if (left.learnsRoutes.yes && right.learnsRoutes.yes && learnKey(left, 'left') !== learnKey(right, 'right')) {
    const where = [['old', left], ['new', right]].map(([word, firewall]) => [word, lineList(firewall.learnsRoutes.lines).slice(2, -1)])
      .filter(([, lines]) => lines).map(([word, lines]) => `${word} ${lines}`);
    assumptions.push(`both firewalls learn the same routes${where.length ? ` (${where.join('; ')})` : ''}`);
  }

  assumptions.push(...hung.assumptions);

  // "Same" about nothing is worthless.
  const nothing = !context.different && !context.passes;
  const alone = nothing && !context.unsettled && !blockers.length;
  const sentenceOfNothing = 'No traffic passes between the compared links of this routing table on either side, so there was nothing to compare';
  if (nothing) blockers.push(sentenceOfNothing);

  let verdict = 'same';
  if (context.different) verdict = 'different';
  else if (context.unsettled || blockers.length || assumptions.length) verdict = 'cannot-tell';

  // Loose statements and those inside rules. A NAT rule can sit in both NAT lists.
  const notUnderstood = SIDES.flatMap((side) => {
    const { notUnderstood: loose, stages, dnat, snat } = context.firewalls[side];
    const inRules = [...stages.flatMap((stage) => stage.rules), ...dnat, ...snat].flatMap((rule) => rule.unread);
    const once = new Map([...loose, ...inRules].map(({ line, text }) => [`${line} ${text}`, { side, line, text }]));
    return [...once.values()].sort((a, b) => a.line - b.line);
  });

  const atLeast = (which) => (context.cut[which] ? 'at least ' : '');
  const count = `${atLeast('differences')}${plural(differences.length, 'difference')}`;
  const unsettled = unsure.length ? `${atLeast('unsure')}${plural(unsure.length, 'thing')} the configs cannot settle` : '';
  let headline = 'These two firewalls treat every packet the same, for the traffic compared.';
  if (alone) headline = `${sentenceOfNothing}.${contexts ? ' Traffic between routing tables is not compared in this version.' : ''}`;
  else if (verdict === 'different') {
    const unread = notUnderstood.length;
    const missed = unread ? `; ${plural(unread, 'statement')} ${unread === 1 ? 'was' : 'were'} not understood` : '';
    headline = `These two firewalls do not treat every packet the same: ${count}${unsettled ? `, and ${unsettled}` : ''}${missed}.`;
  }
  else if (context.unsettled || blockers.length) {
    const reason = unsure.length ? `${unsure[0].why[0]} (${atLeast('unsure')}${plural(unsure.length, 'thing')})` : '';
    const blocked = blockers.length ? `${blockers[0]}${blockers.length > 1 ? `, and ${plural(blockers.length - 1, 'more reason')}` : ''}` : '';
    headline = `Cannot tell whether these two firewalls are the same: ${[reason, blocked].filter(Boolean).join('; ')}.`;
  } else if (assumptions.length) headline = 'Same, if these assumptions hold.';

  // compared: some pair of links of this comparison can meet the rule. A note on a part of a rule does not take it out.
  const side = (firewall, which) => {
    const paired = new Set(table.rows.filter((row) => row.left !== null && row.right !== null).map((row) => row.id));
    const meets = (list, wanted) => list === 'any' || list.some((name) => wanted(context.ids[which].get(name)));
    return {
      name: firewall.name,
      vendor: firewall.vendor,
      rules: firewall.stages.flatMap((stage) => stage.rules).map((rule) => ({
        name: rule.name,
        lines: rule.lines,
        action: rule.action,
        ...(rule.builtIn ? { builtIn: true } : {}),
        compared: meets(rule.in, (id) => paired.has(id)) && meets(rule.out, (id) => id !== undefined),
      })),
    };
  };
  return {
    schema: 1,
    verdict,
    headline,
    left: side(left, 'left'),
    right: side(right, 'right'),
    links: table.rows.map(({ left: old, right: fresh, how }) => ({ left: old, right: fresh, how })),
    differences,
    unsure,
    cut: context.cut.differences || context.cut.unsure,
    assumptions,
    blockers,
    notUnderstood,
    notCompared: [
      ...notComparedOf(context, 'left', left),
      ...notComparedOf(context, 'right', right),
      ...hung.notCompared,
      ...(context.sameLink ? [{ side: context.sameLink, what: 'traffic that enters and leaves by the same link', lines: [] }] : []),
    ],
    checked: context.checked,
  };
}
