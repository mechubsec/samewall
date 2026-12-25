#!/usr/bin/env node
// How long a large comparison takes: node tools/speed.mjs [rules] (default 1000, ten links).

import { fileURLToPath } from 'node:url';

import { compareFirewalls } from '../src/compare.js';
import { readConfig } from '../src/readers/index.js';

const LINKS = 10;

/**
 * Two SRX configs with ten links and `count` global policies each: every rule applies to every link pair, the
 * worst case for one rulebase. The second differs in the action of one rule near the end.
 */
export function largeConfigs(count) {
  const lines = ['set system host-name large'];
  for (let link = 0; link < LINKS; link++) {
    lines.push(`set interfaces ge-0/0/${link} unit 0 family inet address 10.${link}.0.1/16`);
    lines.push(`set security zones security-zone z${link} interfaces ge-0/0/${link}.0`);
  }
  lines.push('set routing-options static route 0.0.0.0/0 next-hop 10.0.0.254');
  for (let rule = 0; rule < count; rule++) {
    const policy = `set security policies global policy p${rule}`;
    lines.push(`set security address-book global address s${rule} 10.${rule % LINKS}.${rule % 250}.0/24`);
    lines.push(`set security address-book global address d${rule} 10.${(rule * 7 + 3) % LINKS}.${(rule * 13) % 250}.${(rule % 4) * 64}/26`);
    lines.push(`set applications application a${rule} protocol ${rule % 3 ? 'tcp' : 'udp'} destination-port ${1000 + (rule * 37) % 5000}`);
    lines.push(`${policy} match source-address s${rule} destination-address d${rule} application a${rule}`);
    lines.push(`${policy} then ${rule % 5 ? 'permit' : 'deny'}`);
  }
  const old = lines.join('\n');
  const changed = count - 3;
  const fresh = old.replace(`policy p${changed} then ${changed % 5 ? 'permit' : 'deny'}`, `policy p${changed} then ${changed % 5 ? 'deny' : 'permit'}`);
  return [old, fresh];
}

/** Read and compare them. @returns {{milliseconds: number, report: object}} */
export function measure(count) {
  const [old, fresh] = largeConfigs(count);
  const started = performance.now();
  const report = compareFirewalls(readConfig(old), readConfig(fresh));
  return { milliseconds: Math.round(performance.now() - started), report };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const count = Number(process.argv[2] ?? 1000);
  const { milliseconds, report } = measure(count);
  console.log(`${count} rules a side, ${LINKS} links: ${report.verdict}, ${report.differences.length} differences, ${report.stats.nodes} nodes, ${milliseconds} ms`);
  if (report.verdict !== 'different' || (count >= 1000 && milliseconds > 20_000)) process.exitCode = 1;
}
