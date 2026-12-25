// Whole-system checks: an invented statement next to every line of every sample.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { compareFirewalls } from '../src/compare.js';
import { readConfig } from '../src/readers/index.js';
import { LONG, SAMPLES, insertions, pathTo, spread } from './mutate.mjs';

// ---- Unknown and widening statements ----

// An invented statement that ends in "same" without being listed. Harmless: it names something no rule uses, or
// sits in a part that the spec does not compare.
const HARMLESS = new Map([
  ['office.srx.set', ({ added }) => /^set (version|system|security nat proxy-arp)\b/.test(added)
    || /^set (interfaces( \S+ unit)?|security zones security-zone|security address-book global address|applications application|security nat destination pool) x-invented-knob$/.test(added)],
  ['office.srx.conf', ({ path }) => /^system \{|proxy-arp/.test(path)],
  ['office.fortigate.conf', ({ path }) => /^($|config system global|config vpn ipsec phase1-interface)/.test(path)],
  ['office.panos.xml', ({ added }) => /deviceconfig/.test(added)],
  ['office.asa.cfg', ({ path }) => /^(crypto|class-map|policy-map)/.test(path)],
]);
for (const sample of SAMPLES) {
  test(`an invented statement is never "same": ${sample.file}`, (t) => {
    const base = readConfig(sample.text);
    const skipped = [];
    for (const place of spread(insertions(sample), 12)) {
      let firewall;
      try {
        firewall = readConfig(place.text);
      } catch (error) {
        assert.equal(error.name, 'ReaderError', `line ${place.at}: ${error.message}`);
        continue;
      }
      if (compareFirewalls(base, firewall).verdict !== 'same') continue;
      if (firewall.notCompared.some((each) => each.lines.includes(place.at))) continue;
      const found = { ...place, path: pathTo(place.text, place.at) };
      if (LONG) t.diagnostic(`same: line ${place.at}: ${place.added.trim()} (${found.path})`);
      if (!HARMLESS.get(sample.file)(found)) skipped.push(`line ${place.at}: ${place.added.trim()} (${found.path})`);
    }
    assert.deepEqual(skipped, []);
  });
}
