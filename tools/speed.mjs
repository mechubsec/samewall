#!/usr/bin/env node
// How long a large comparison takes, SRX against SRX and SRX against FortiGate:
// node tools/speed.mjs [rules] (default 1000, ten links).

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

/** The second of those configs, written for FortiGate. */
export function largeFortigate(count) {
  const links = [];
  const addresses = [];
  const services = [];
  const policies = [];
  for (let link = 0; link < LINKS; link++) links.push(`edit "port${link}"\nset ip 10.${link}.0.1 255.255.0.0\nset type physical\nnext`);
  for (let rule = 0; rule < count; rule++) {
    addresses.push(`edit "s${rule}"\nset subnet 10.${rule % LINKS}.${rule % 250}.0 255.255.255.0\nnext`);
    addresses.push(`edit "d${rule}"\nset subnet 10.${(rule * 7 + 3) % LINKS}.${(rule * 13) % 250}.${(rule % 4) * 64} 255.255.255.192\nnext`);
    services.push(`edit "a${rule}"\nset ${rule % 3 ? 'tcp' : 'udp'}-portrange ${1000 + (rule * 37) % 5000}\nnext`);
    const permits = (rule % 5 !== 0) !== (rule === count - 3);
    policies.push(`edit ${rule + 1}\nset name "p${rule}"\nset srcintf "any"\nset dstintf "any"\nset srcaddr "s${rule}"\nset dstaddr "d${rule}"\nset action ${permits ? 'accept' : 'deny'}\nset schedule "always"\nset service "a${rule}"\nnext`);
  }
  const section = (name, entries) => `config ${name}\n${entries.join('\n')}\nend`;
  return ['#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin',
    section('system global', ['set hostname "large"']), section('system interface', links), section('firewall address', addresses),
    section('firewall service custom', services), section('firewall policy', policies),
    section('router static', ['edit 1\nset gateway 10.0.0.254\nset device "port0"\nnext']), ''].join('\n');
}

/** Read and compare them. @returns {{milliseconds: number, report: object}} */
export function measure(count, { vendors = false } = {}) {
  const [old, changed] = largeConfigs(count);
  const fresh = vendors ? largeFortigate(count) : changed;
  const started = performance.now();
  const report = compareFirewalls(readConfig(old), readConfig(fresh));
  return { milliseconds: Math.round(performance.now() - started), report };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const count = Number(process.argv[2] ?? 1000);
  for (const vendors of [false, true]) {
    const { milliseconds, report } = measure(count, { vendors });
    console.log(`${count} rules a side, ${LINKS} links, ${vendors ? 'SRX against FortiGate' : 'SRX against SRX'}: ${report.verdict}, ${report.differences.length} differences, ${report.stats.nodes} nodes, ${milliseconds} ms`);
    if (report.verdict !== 'different' || (count >= 1000 && milliseconds > 20_000)) process.exitCode = 1;
  }
}
