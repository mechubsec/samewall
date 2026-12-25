import test from 'node:test';
import assert from 'node:assert/strict';
import { createSets, TooLarge } from '../src/sets.js';

const FIELDS = ['ingress', 'egress', 'protocol', 'destinationPort', 'destination', 'source', 'sourcePort'];
const widthIn = (family, field) => {
  if (field === 'destination' || field === 'source') return family === 4 ? 32 : 128;
  return field === 'destinationPort' || field === 'sourcePort' ? 16 : 8;
};
const isAddress = (field) => field === 'destination' || field === 'source';

/** Seeded generator, so a failure repeats. */
const randomizer = (seed) => () => {
  seed = (seed + 0x6D2B79F5) | 0;
  let mix = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  mix = (mix + Math.imul(mix ^ (mix >>> 7), 61 | mix)) ^ mix;
  return ((mix ^ (mix >>> 14)) >>> 0) / 4294967296;
};
const below = (random, limit) => Math.floor(random() * limit);
const bigRandom = (random, bits) => {
  let value = 0n;
  for (let i = 0; i < bits; i += 16) value = (value << 16n) | BigInt(below(random, 65536));
  return value & ((1n << BigInt(bits)) - 1n);
};
/** Values cluster around a few points, so random ranges and packets often meet. */
const someValue = (random, family, field) => {
  const width = widthIn(family, field);
  const top = (1n << BigInt(width)) - 1n;
  const anchors = [0n, top, top >> 1n, (top >> 1n) + 1n, top / 3n, 80n];
  const roll = random();
  if (roll < 0.15) return bigRandom(random, width);
  const value = anchors[below(random, anchors.length)] + BigInt(below(random, 9) - 4);
  return value < 0n ? 0n : value > top ? top : value;
};
const asField = (field, value) => (isAddress(field) ? value : Number(value));

const somePacket = (random, family, names) => {
  const packet = { family, conditions: new Map(names.map((name) => [name, random() < 0.5])) };
  for (const field of FIELDS) packet[field] = asField(field, someValue(random, family, field));
  return packet;
};

/** A random formula as a plain tree; holds() is the independent meaning of it. */
const someFormula = (random, family, fields, names, depth) => {
  if (depth === 0 || random() < 0.25) {
    if (names.length && random() < 0.3) return { op: 'variable', name: names[below(random, names.length)] };
    const field = fields[below(random, fields.length)];
    const ends = [someValue(random, family, field), someValue(random, family, field)].sort((a, b) => (a < b ? -1 : 1));
    return { op: 'range', field, low: ends[0], high: ends[1] };
  }
  const op = ['and', 'or', 'minus', 'not'][below(random, 4)];
  const left = someFormula(random, family, fields, names, depth - 1);
  return op === 'not' ? { op, left } : { op, left, right: someFormula(random, family, fields, names, depth - 1) };
};
const holds = (node, packet) => {
  if (node.op === 'variable') return packet.conditions.get(node.name) === true;
  if (node.op === 'range') return BigInt(packet[node.field]) >= node.low && BigInt(packet[node.field]) <= node.high;
  if (node.op === 'not') return !holds(node.left, packet);
  const left = holds(node.left, packet);
  const right = holds(node.right, packet);
  if (node.op === 'and') return left && right;
  if (node.op === 'or') return left || right;
  return left && !right;
};
const build = (sets, node) => {
  if (node.op === 'variable') return sets.variable(node.name);
  if (node.op === 'range') return sets.range(node.field, node.low, node.high);
  if (node.op === 'not') return sets.not(build(sets, node.left));
  return sets[node.op](build(sets, node.left), build(sets, node.right));
};
/** The same meaning, built another way. */
const rebuild = (sets, node) => {
  if (node.op === 'variable') return sets.not(sets.not(sets.variable(node.name)));
  if (node.op === 'range') {
    const middle = (node.low + node.high) / 2n;
    const upper = middle < node.high ? sets.range(node.field, middle + 1n, node.high) : sets.EMPTY;
    return sets.any([upper, sets.range(node.field, node.low, middle)]);
  }
  if (node.op === 'not') return sets.minus(sets.ALL, rebuild(sets, node.left));
  const left = rebuild(sets, node.left);
  const right = rebuild(sets, node.right);
  if (node.op === 'and') return sets.not(sets.or(sets.not(right), sets.not(left)));
  if (node.op === 'or') return sets.not(sets.and(sets.not(right), sets.not(left)));
  return sets.and(sets.not(right), left);
};

const NAMES = ['rule app:ssl', '__proto__', 'constructor'];

test('empty and all', () => {
  const sets = createSets({ family: 4 });
  assert.equal(sets.EMPTY, 0);
  assert.equal(sets.ALL, 1);
  assert.equal(sets.not(sets.EMPTY), 1);
  assert.equal(sets.any([]), 0);
  assert.equal(sets.range('protocol', 0, 255), 1);
  assert.equal(sets.range('source', 0n, 0xffffffffn), 1);
  assert.equal(sets.nodeCount(), 2);
});

test('range holds exactly its ends, on every field of both families', () => {
  for (const family of [4, 6]) {
    const sets = createSets({ family });
    const random = randomizer(family);
    for (const field of FIELDS) {
      const top = (1n << BigInt(widthIn(family, field))) - 1n;
      for (let round = 0; round < 40; round++) {
        const [low, high] = [someValue(random, family, field), someValue(random, family, field)].sort((a, b) => (a < b ? -1 : 1));
        const set = sets.range(field, asField(field, low), asField(field, high));
        for (const value of [0n, low - 1n, low, high, high + 1n, top]) {
          if (value < 0n || value > top) continue;
          const packet = { ...somePacket(random, family, []), [field]: asField(field, value) };
          assert.equal(sets.has(set, packet), value >= low && value <= high, `${family} ${field} ${low}..${high} at ${value}`);
        }
      }
    }
  }
});

test('range refuses values outside the field and unknown fields', () => {
  const sets = createSets({ family: 4 });
  assert.throws(() => sets.range('protocol', 0, 256), RangeError);
  assert.throws(() => sets.range('destination', 0n, 1n << 32n), RangeError);
  assert.throws(() => sets.range('sourcePort', -1, 3), RangeError);
  assert.throws(() => sets.range('port', 0, 1), /unknown field/);
  assert.equal(sets.range('sourcePort', 5, 4), sets.EMPTY);
});

test('random formulas agree with direct evaluation, and equal formulas are one integer', () => {
  for (const family of [4, 6]) {
    const sets = createSets({ family });
    const random = randomizer(100 + family);
    let inside = 0;
    for (let round = 0; round < 150; round++) {
      const fields = [FIELDS[below(random, FIELDS.length)], FIELDS[below(random, FIELDS.length)]];
      const formula = someFormula(random, family, fields, NAMES, 4);
      const set = build(sets, formula);
      assert.equal(rebuild(sets, formula), set, `round ${round}`);
      for (let i = 0; i < 200; i++) {
        const packet = somePacket(random, family, NAMES);
        const expected = holds(formula, packet);
        if (expected) inside++;
        assert.equal(sets.has(set, packet), expected, `family ${family} round ${round}`);
      }
    }
    assert.ok(inside > 3000 && inside < 27000, `packets are not one-sided: ${inside}`);
  }
});

test('shift equals substituting the field', () => {
  for (const family of [4, 6]) {
    const sets = createSets({ family });
    const random = randomizer(200 + family);
    for (const field of ['destination', 'destinationPort']) {
      const width = widthIn(family, field);
      for (let round = 0; round < 120; round++) {
        const formula = someFormula(random, family, [field, field, 'protocol', 'source'], NAMES, 4);
        const set = build(sets, formula);
        const freeBits = round < 2 ? round * width : below(random, width + 1);
        const toLow = (someValue(random, family, field) >> BigInt(freeBits)) << BigInt(freeBits);
        const shifted = sets.shift(set, field, asField(field, toLow), freeBits);
        for (let i = 0; i < 100; i++) {
          const packet = somePacket(random, family, NAMES);
          const moved = toLow + (BigInt(packet[field]) & ((1n << BigInt(freeBits)) - 1n));
          assert.equal(sets.has(shifted, packet), holds(formula, { ...packet, [field]: asField(field, moved) }), `${family} ${field} round ${round}`);
        }
      }
    }
  }
});

test('shift refuses a block that is not aligned or does not fit', () => {
  const sets = createSets({ family: 4 });
  assert.throws(() => sets.shift(sets.ALL, 'destinationPort', 81, 4), RangeError);
  assert.throws(() => sets.shift(sets.ALL, 'destinationPort', 0, 17), RangeError);
  assert.throws(() => sets.shift(sets.ALL, 'destinationPort', 65536, 0), RangeError);
});

test('forSome and forAll over conditions match all eight assignments', () => {
  const sets = createSets({ family: 4 });
  const random = randomizer(300);
  for (let round = 0; round < 200; round++) {
    const formula = someFormula(random, 4, ['destinationPort', 'source'], NAMES, 4);
    const set = build(sets, formula);
    const some = sets.forSome(set, 'conditions');
    const all = sets.forAll(set, 'conditions');
    assert.deepEqual(sets.variablesIn(some), []);
    assert.deepEqual(sets.variablesIn(all), []);
    for (let i = 0; i < 50; i++) {
      const packet = somePacket(random, 4, NAMES);
      const results = Array.from({ length: 8 }, (_, mask) => holds(formula, { ...packet, conditions: new Map(NAMES.map((name, bit) => [name, ((mask >> bit) & 1) === 1])) }));
      assert.equal(sets.has(some, packet), results.includes(true), `some, round ${round}`);
      assert.equal(sets.has(all, packet), !results.includes(false), `all, round ${round}`);
    }
  }
});

test('forSome and forAll over a field match trying every value', () => {
  const sets = createSets({ family: 4 });
  const random = randomizer(400);
  for (let round = 0; round < 60; round++) {
    const formula = someFormula(random, 4, ['egress', 'ingress', 'protocol'], NAMES, 4);
    const set = build(sets, formula);
    const some = sets.forSome(set, 'egress');
    const all = sets.forAll(set, 'egress');
    for (let i = 0; i < 20; i++) {
      const packet = somePacket(random, 4, NAMES);
      const results = Array.from({ length: 256 }, (_, egress) => holds(formula, { ...packet, egress }));
      assert.equal(sets.has(some, packet), results.includes(true), `some, round ${round}`);
      assert.equal(sets.has(all, packet), !results.includes(false), `all, round ${round}`);
    }
  }
});

test('values are sorted and merged, with numbers for ports and bigints for addresses', () => {
  const sets = createSets({ family: 4 });
  const set = sets.any([sets.range('destinationPort', 443, 443), sets.range('destinationPort', 20, 21), sets.range('destinationPort', 22, 25), sets.range('destinationPort', 80, 90)]);
  assert.deepEqual(sets.values(set, 'destinationPort', 10), { ranges: [[20, 25], [80, 90], [443, 443]], complete: true });
  assert.deepEqual(sets.values(set, 'destinationPort', 3), { ranges: [[20, 25], [80, 90], [443, 443]], complete: true });
  assert.deepEqual(sets.values(set, 'destinationPort', 2), { ranges: [[20, 25], [80, 90]], complete: false });
  assert.deepEqual(sets.values(set, 'source', 2), { ranges: [[0n, 0xffffffffn]], complete: true });
  assert.deepEqual(sets.values(sets.EMPTY, 'source', 2), { ranges: [], complete: true });
  assert.deepEqual(sets.values(sets.ALL, 'protocol', 1), { ranges: [[0, 255]], complete: true });
});

test('values stops at the limit on a set with astronomically many ranges', () => {
  const sets = createSets({ family: 6 });
  // Odd addresses: constrain only the lowest bit of the 128.
  const odd = sets.shift(sets.range('destination', 1n, 1n), 'destination', 0n, 1);
  let oddBit = odd;
  for (const field of ['source']) oddBit = sets.and(oddBit, sets.range(field, 0n, 0n));
  assert.deepEqual(sets.values(oddBit, 'destination', 3), { ranges: [[1n, 1n], [3n, 3n], [5n, 5n]], complete: false });
});

test('values equals the projection found by trying every value', () => {
  const sets = createSets({ family: 4 });
  const random = randomizer(500);
  for (let round = 0; round < 100; round++) {
    // One point on the other fields, so membership by value can be read with has().
    const formula = someFormula(random, 4, ['egress'], [], 5);
    const set = sets.and(build(sets, formula), sets.and(sets.range('ingress', 3, 3), sets.variable('x')));
    const expected = [];
    for (let egress = 0; egress < 256; egress++) {
      if (!holds(formula, { egress, conditions: new Map() })) continue;
      if (expected.length && expected.at(-1)[1] === egress - 1) expected.at(-1)[1] = egress;
      else expected.push([egress, egress]);
    }
    assert.deepEqual(sets.values(set, 'egress', 200), { ranges: expected, complete: true }, `round ${round}`);
  }
});

test('pick gives a member, or null for the empty set', () => {
  const sets = createSets({ family: 6 });
  assert.equal(sets.pick(sets.EMPTY), null);
  const random = randomizer(600);
  for (let round = 0; round < 200; round++) {
    const set = build(sets, someFormula(random, 6, FIELDS, NAMES, 4));
    if (set === sets.EMPTY) continue;
    const packet = sets.pick(set);
    assert.equal(packet.family, 6);
    assert.equal(typeof packet.destination, 'bigint');
    assert.equal(typeof packet.sourcePort, 'number');
    assert.equal(sets.has(set, packet), true, `round ${round}`);
  }
  const one = sets.and(sets.and(sets.range('destination', 9n, 20n), sets.range('protocol', 6, 17)), sets.variable('y'));
  assert.deepEqual(sets.pick(one), { family: 6, ingress: 0, egress: 0, protocol: 6, destinationPort: 0, destination: 9n, source: 0n, sourcePort: 0, conditions: new Map([['y', true]]) });
});

test('variables are shared by name, and listed in creation order', () => {
  const sets = createSets({ family: 4 });
  const first = sets.variable('b');
  const second = sets.variable('a');
  assert.equal(sets.variable('b'), first);
  assert.notEqual(first, second);
  assert.deepEqual(sets.variablesIn(sets.or(second, sets.and(first, sets.range('source', 5n, 5n)))), ['b', 'a']);
  assert.deepEqual(sets.variablesIn(sets.ALL), []);
});

test('deep sets: 128-bit fields and several hundred conditions do not overflow the stack', () => {
  const sets = createSets({ family: 6 });
  let chain = sets.and(sets.range('destination', 1n, (1n << 127n) + 5n), sets.range('source', 3n, (1n << 126n) + 7n));
  const names = Array.from({ length: 800 }, (_, i) => `c${i}`);
  for (let i = names.length - 1; i >= 0; i--) chain = sets.and(sets.variable(names[i]), chain);
  assert.equal(sets.minus(chain, sets.not(chain)), chain);
  assert.equal(sets.variablesIn(chain).length, 800);
  assert.equal(sets.has(chain, sets.pick(chain)), true);
  assert.equal(sets.forSome(chain, 'source'), sets.forAll(sets.forSome(chain, 'source'), 'egress'));
  assert.notEqual(sets.forSome(chain, 'conditions'), sets.EMPTY);
  assert.equal(sets.forAll(chain, 'conditions'), sets.EMPTY);
  assert.deepEqual(sets.values(chain, 'destination', 5), { ranges: [[1n, (1n << 127n) + 5n]], complete: true });
  assert.notEqual(sets.shift(chain, 'destination', 0n, 128), sets.EMPTY);
});

test('growth past the first table size keeps sets canonical', () => {
  const sets = createSets({ family: 4 });
  const points = Array.from({ length: 8000 }, (_, i) => BigInt(Math.imul(i + 1, 2654435761) >>> 0));
  const forward = sets.any(points.map((point) => sets.range('source', point, point)));
  assert.ok(sets.nodeCount() > 1 << 17, `grew to ${sets.nodeCount()}`);
  const backward = points.toReversed().reduce((all, point) => sets.or(all, sets.range('source', point, point)), sets.EMPTY);
  assert.equal(backward, forward);
  assert.equal(sets.values(forward, 'source', 10000).ranges.length, 8000);
});

test('maxNodes throws TooLarge', () => {
  const sets = createSets({ family: 4, maxNodes: 100 });
  assert.throws(() => {
    for (let i = 0; i < 100; i++) sets.range('source', BigInt(i * 1000 + 1), BigInt(i * 1000 + 7));
  }, TooLarge);
  assert.ok(sets.nodeCount() <= 100);
});

test('two random 200-rule first-match passes finish in under 5 seconds', () => {
  const started = performance.now();
  const sets = createSets({ family: 4 });
  const random = randomizer(700);
  const address = () => {
    const bits = [0, 0, 8, 8, 16][below(random, 5)];
    const low = (BigInt((10 << 24) + (below(random, 40) << 16) + below(random, 65536)) >> BigInt(bits)) << BigInt(bits);
    return [low, low + (1n << BigInt(bits)) - 1n];
  };
  const rules = Array.from({ length: 200 }, () => ({
    source: Array.from({ length: 1 + below(random, 5) }, address),
    destination: Array.from({ length: 1 + below(random, 5) }, address),
    port: 1 + below(random, 9000),
    permit: random() > 0.2,
  }));
  const pass = (list) => {
    let remaining = sets.ALL;
    let permitted = sets.EMPTY;
    for (const rule of list) {
      const match = sets.and(sets.and(
        sets.any(rule.source.map(([low, high]) => sets.range('source', low, high))),
        sets.any(rule.destination.map(([low, high]) => sets.range('destination', low, high)))),
      sets.and(sets.range('protocol', 6, 6), sets.range('destinationPort', rule.port, rule.port)));
      if (rule.permit) permitted = sets.or(permitted, sets.and(remaining, match));
      remaining = sets.minus(remaining, match);
    }
    return permitted;
  };
  const first = pass(rules);
  const changed = rules.map((rule, i) => (i === 100 ? { ...rule, port: 9999, permit: true } : rule));
  const second = pass(changed);
  assert.equal(pass(rules), first);
  assert.notEqual(second, first);
  assert.ok(performance.now() - started < 5000);
});

test('forAllOf quantifies only the named conditions', () => {
  const sets = createSets({ family: 4 });
  const [a, b] = ['a', 'b'].map((name) => sets.variable(name));
  const either = sets.or(a, b);
  assert.equal(sets.forAllOf(either, new Set(['b'])), a);
  assert.equal(sets.forAllOf(sets.and(a, b), new Set(['a'])), sets.EMPTY);
  assert.equal(sets.forAllOf(either, new Set()), either);
});
