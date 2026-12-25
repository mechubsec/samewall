// Whole-system checks: every line of every sample deleted, and the oracle against the sets.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { compareFirewalls } from '../src/compare.js';
import { readConfig } from '../src/readers/index.js';
import { LONG, SAMPLES, deletions, firstDifference, oracleDisagreements, spread } from './mutate.mjs';

// ---- Deleted lines ----

for (const sample of SAMPLES) {
  test(`no deleted line hides a difference behind "same": ${sample.file}`, (t) => {
    const base = readConfig(sample.text);
    for (const { at, removed, text } of spread(deletions(sample), 12)) {
      let firewall;
      try {
        firewall = readConfig(text);
      } catch (error) {
        assert.equal(error.name, 'ReaderError', `line ${at}: ${error.message}`);
        continue;
      }
      if (compareFirewalls(base, firewall).verdict !== 'same') continue;
      if (LONG) t.diagnostic(`same without line ${at}: ${removed.trim()}`);
      assert.equal(firstDifference(base, firewall, '', LONG ? 20_000 : 2000), null, `without line ${at}: ${removed}`);
    }
  });
}

// ---- The oracle and the sets ----

for (const sample of SAMPLES) {
  test(`the oracle and the sets agree on every packet: ${sample.file}`, () => {
    const { wrong, kinds } = oracleDisagreements(sample.text, LONG ? 100_000 : 10_000);
    assert.equal(wrong.length, 0, JSON.stringify(wrong[0], (_, value) => (typeof value === 'bigint' ? String(value) : value)));
    assert.ok(kinds.has('forward') && kinds.has('drop'), `reached only ${[...kinds]}`);
  });
}
