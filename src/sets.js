// Exact packet sets as reduced ordered binary decision diagrams over typed arrays.
// A set is a node number, and each distinct set has exactly one, so equality is ===.

import { widthOf } from './ip.js';

const EMPTY = 0;
const ALL = 1;
const TERMINAL = 0x7fffffff; // level of EMPTY and ALL, after every variable
const AND = 1;
const OR = 2;
const MINUS = 3;
const START_SIZE = 1 << 16;
const CACHE_LIMIT = 1 << 22;

/** Thrown when a comparison needs more than maxNodes nodes. No result can be trusted after it. */
export class TooLarge extends Error {
  constructor(maxNodes) {
    super(`too large to compare: more than ${maxNodes} nodes`);
    this.name = 'TooLarge';
  }
}

const hash = (first, second, third) => {
  let mix = Math.imul(first, 0x9e3779b1);
  mix = Math.imul(mix ^ (mix >>> 15) ^ second, 0x85ebca6b);
  mix = Math.imul(mix ^ (mix >>> 13) ^ third, 0xc2b2ae35);
  return mix ^ (mix >>> 16);
};

/**
 * A set engine for one IP version. Both firewalls of a comparison share it.
 * Fields are most significant bit first; conditions come after all fields, in order of first use.
 */
export function createSets({ family, maxNodes = 16_000_000 }) {
  if (family !== 4 && family !== 6) throw new RangeError(`bad IP version ${family}`);

  // field -> {start: first level, width}
  const fields = new Map();
  const fieldAt = []; // level -> {name, shift: BigInt position of the bit in the field}
  let total = 0;
  for (const [name, width] of [['ingress', 8], ['egress', 8], ['protocol', 8], ['destinationPort', 16], ['destination', widthOf(family)], ['source', widthOf(family)], ['sourcePort', 16]]) {
    fields.set(name, { start: total, width });
    for (let i = 0; i < width; i++) fieldAt.push({ name, shift: BigInt(width - 1 - i) });
    total += width;
  }
  const names = []; // condition names; names[i] is at level total + i
  const levels = new Map();

  let capacity = Math.min(START_SIZE, Math.max(maxNodes, 2));
  let level = new Int32Array(capacity);
  let low = new Int32Array(capacity);
  let high = new Int32Array(capacity);
  level[EMPTY] = level[ALL] = TERMINAL;
  let count = 2;
  let table = new Int32Array(START_SIZE); // unique table: node numbers, 0 is a free slot
  let cache = new Int32Array(START_SIZE * 4); // lossy: [a, b, operation, result]; operation 0 is free

  const grow = () => {
    const size = Math.min(capacity * 2, maxNodes);
    // All three or none: writes past the end of a typed array are silently lost.
    const next = [level, low, high].map((old) => {
      const array = new Int32Array(size);
      array.set(old);
      return array;
    });
    [level, low, high] = next;
    capacity = size;
  };

  const rehash = () => {
    const next = new Int32Array(table.length * 2);
    const mask = next.length - 1;
    for (let node = 2; node < count; node++) {
      let slot = hash(level[node], low[node], high[node]) & mask;
      while (next[slot] !== 0) slot = (slot + 1) & mask;
      next[slot] = node;
    }
    table = next; // only once it is complete
    if (cache.length < CACHE_LIMIT * 4) cache = new Int32Array(cache.length * 2);
  };

  /** The one node that tests `at` and goes to `whenZero` or `whenOne`. */
  const make = (at, whenZero, whenOne) => {
    if (whenZero === whenOne) return whenZero;
    const mask = table.length - 1;
    let slot = hash(at, whenZero, whenOne) & mask;
    for (let node = table[slot]; node !== 0; node = table[slot]) {
      if (level[node] === at && low[node] === whenZero && high[node] === whenOne) return node;
      slot = (slot + 1) & mask;
    }
    if (count >= maxNodes) throw new TooLarge(maxNodes);
    if (count === capacity) grow();
    const node = count++;
    level[node] = at;
    low[node] = whenZero;
    high[node] = whenOne;
    table[slot] = node;
    if (count * 2 > table.length) rehash();
    return node;
  };

  // Recursion goes one level down per call, so its depth is at most the number of variables.
  const apply = (operation, first, second) => {
    let a = first;
    let b = second;
    if (operation === AND) {
      if (a === EMPTY || b === EMPTY) return EMPTY;
      if (a === ALL) return b;
      if (b === ALL || a === b) return a;
    } else if (operation === OR) {
      if (a === ALL || b === ALL) return ALL;
      if (a === EMPTY) return b;
      if (b === EMPTY || a === b) return a;
    } else {
      if (a === EMPTY || b === ALL || a === b) return EMPTY;
      if (b === EMPTY) return a;
    }
    if (operation !== MINUS && a > b) { a = second; b = first; }
    let slot = (hash(a, b, operation) & ((cache.length >> 2) - 1)) * 4;
    if (cache[slot] === a && cache[slot + 1] === b && cache[slot + 2] === operation) return cache[slot + 3];
    const at = Math.min(level[a], level[b]);
    const aTests = level[a] === at;
    const bTests = level[b] === at;
    const aOne = aTests ? high[a] : a;
    const bOne = bTests ? high[b] : b;
    const whenZero = apply(operation, aTests ? low[a] : a, bTests ? low[b] : b);
    const result = make(at, whenZero, apply(operation, aOne, bOne));
    slot = (hash(a, b, operation) & ((cache.length >> 2) - 1)) * 4; // the cache may have grown meanwhile
    cache[slot] = a;
    cache[slot + 1] = b;
    cache[slot + 2] = operation;
    cache[slot + 3] = result;
    return result;
  };

  const and = (a, b) => apply(AND, a, b);
  const or = (a, b) => apply(OR, a, b);
  const minus = (a, b) => apply(MINUS, a, b);
  const not = (a) => apply(MINUS, ALL, a);

  /** Union of a list, paired up so that no single set grows one item at a time. */
  const any = (list) => {
    let round = list;
    while (round.length > 1) {
      const next = [];
      for (let i = 0; i < round.length; i += 2) next.push(i + 1 < round.length ? or(round[i], round[i + 1]) : round[i]);
      round = next;
    }
    return round.length ? round[0] : EMPTY;
  };

  const fieldNamed = (name) => {
    const field = fields.get(name);
    if (!field) throw new RangeError(`unknown field ${name}`);
    return field;
  };

  const valueIn = (width, value) => {
    const big = BigInt(value);
    if (big < 0n || big >> BigInt(width) !== 0n) throw new RangeError(`${value} does not fit in ${width} bits`);
    return big;
  };

  const range = (name, from, to) => {
    const { start, width } = fieldNamed(name);
    const least = valueIn(width, from);
    const most = valueIn(width, to);
    let atLeast = ALL;
    let atMost = ALL;
    for (let i = 0; i < width; i++) {
      const at = start + width - 1 - i;
      atLeast = (least >> BigInt(i)) & 1n ? make(at, EMPTY, atLeast) : make(at, atLeast, ALL);
      atMost = (most >> BigInt(i)) & 1n ? make(at, ALL, atMost) : make(at, atMost, EMPTY);
    }
    return and(atLeast, atMost);
  };

  const variable = (name) => {
    if (!levels.has(name)) {
      levels.set(name, total + names.length);
      names.push(name);
    }
    return make(levels.get(name), EMPTY, ALL);
  };

  const shift = (set, name, toLow, freeBits) => {
    const { start, width } = fieldNamed(name);
    const base = valueIn(width, toLow);
    if (!Number.isInteger(freeBits) || freeBits < 0 || freeBits > width || base % (1n << BigInt(freeBits)) !== 0n) {
      throw new RangeError(`${toLow} is not a block of ${freeBits} free bits in ${name}`);
    }
    const fixedEnd = start + width - freeBits; // the high bits are fixed to toLow's, the low ones stay
    const done = new Map();
    const walk = (node) => {
      const at = level[node];
      if (at >= fixedEnd) return node;
      let result = done.get(node);
      if (result !== undefined) return result;
      if (at >= start) result = walk((base >> fieldAt[at].shift) & 1n ? high[node] : low[node]);
      else result = make(at, walk(low[node]), walk(high[node]));
      done.set(node, result);
      return result;
    };
    return walk(set);
  };

  /** Remove the variables in levels [from, to) by joining their two branches. */
  const quantify = (set, what, operation) => {
    if (what === 'conditions') {
      // Only conditions follow the fields, and a node that is not a terminal is neither empty nor all.
      const done = new Map();
      const walk = (node) => {
        if (level[node] >= total) {
          if (operation === OR) return node === EMPTY ? EMPTY : ALL;
          return node === ALL ? ALL : EMPTY;
        }
        let result = done.get(node);
        if (result !== undefined) return result;
        result = make(level[node], walk(low[node]), walk(high[node]));
        done.set(node, result);
        return result;
      };
      return walk(set);
    }
    const { start, width } = fieldNamed(what);
    const done = new Map();
    const walk = (node) => {
      const at = level[node];
      if (at >= start + width) return node;
      let result = done.get(node);
      if (result !== undefined) return result;
      const whenZero = walk(low[node]);
      const whenOne = walk(high[node]);
      result = at >= start ? apply(operation, whenZero, whenOne) : make(at, whenZero, whenOne);
      done.set(node, result);
      return result;
    };
    return walk(set);
  };
  const forSome = (set, what) => quantify(set, what, OR);
  const forAll = (set, what) => quantify(set, what, AND);
  /** forAll over some of the conditions only: those whose names `which` holds. */
  const forAllOf = (set, which) => {
    const done = new Map();
    const walk = (node) => {
      if (node <= ALL) return node;
      let result = done.get(node);
      if (result !== undefined) return result;
      const at = level[node];
      const whenZero = walk(low[node]);
      const whenOne = walk(high[node]);
      result = at >= total && which.has(names[at - total]) ? apply(AND, whenZero, whenOne) : make(at, whenZero, whenOne);
      done.set(node, result);
      return result;
    };
    return walk(set);
  };

  const has = (set, packet) => {
    let node = set;
    while (node > ALL) {
      const at = level[node];
      const one = at < total
        ? (BigInt(packet[fieldAt[at].name]) >> fieldAt[at].shift) & 1n
        : packet.conditions.get(names[at - total]) === true;
      node = one ? high[node] : low[node];
    }
    return node === ALL;
  };

  /** The member with the smallest values: every bit and condition is 0 unless the set forces it. */
  const pick = (set) => {
    if (set === EMPTY) return null;
    const packet = { family, ingress: 0n, egress: 0n, protocol: 0n, destinationPort: 0n, destination: 0n, source: 0n, sourcePort: 0n, conditions: new Map() };
    for (let node = set; node !== ALL;) {
      const at = level[node];
      const one = low[node] === EMPTY;
      if (at >= total) packet.conditions.set(names[at - total], one);
      else if (one) packet[fieldAt[at].name] |= 1n << fieldAt[at].shift;
      node = one ? high[node] : low[node];
    }
    for (const name of ['ingress', 'egress', 'protocol', 'destinationPort', 'sourcePort']) packet[name] = Number(packet[name]);
    return packet;
  };

  /** The values one field takes in the set. Addresses are bigints, the other fields numbers. */
  const values = (set, name, limit) => {
    const { start, width } = fieldNamed(name);
    const end = start + width;
    const done = new Map();
    const project = (node) => {
      const at = level[node];
      // Every node but EMPTY has a member, whatever the later variables are.
      if (at >= end) return node === EMPTY ? EMPTY : ALL;
      let result = done.get(node);
      if (result !== undefined) return result;
      const whenZero = project(low[node]);
      const whenOne = project(high[node]);
      result = at < start ? or(whenZero, whenOne) : make(at, whenZero, whenOne);
      done.set(node, result);
      return result;
    };
    const ranges = [];
    let complete = true;
    // In value order. A node that is not a terminal holds a gap, so the limit also bounds the work.
    const walk = (node, bit, from) => {
      if (node === EMPTY || !complete) return;
      if (node === ALL) {
        const to = from + (1n << BigInt(width - bit)) - 1n;
        const last = ranges.at(-1);
        if (last && last[1] + 1n === from) last[1] = to;
        else if (ranges.length < limit) ranges.push([from, to]);
        else complete = false;
        return;
      }
      const tests = level[node] === start + bit;
      walk(tests ? low[node] : node, bit + 1, from);
      walk(tests ? high[node] : node, bit + 1, from + (1n << BigInt(width - 1 - bit)));
    };
    walk(project(set), 0, 0n);
    const isAddress = name === 'destination' || name === 'source';
    return { ranges: isAddress ? ranges : ranges.map(([from, to]) => [Number(from), Number(to)]), complete };
  };

  const variablesIn = (set) => {
    const seen = new Set();
    const used = new Set();
    const pending = [set];
    while (pending.length) {
      const node = pending.pop();
      if (node <= ALL || seen.has(node)) continue;
      seen.add(node);
      if (level[node] >= total) used.add(level[node] - total);
      pending.push(low[node], high[node]);
    }
    return [...used].sort((a, b) => a - b).map((index) => names[index]);
  };

  return {
    EMPTY, ALL, and, or, minus, not, any, range, variable, shift, forSome, forAll, forAllOf, has, pick, values, variablesIn,
    nodeCount: () => count,
  };
}
