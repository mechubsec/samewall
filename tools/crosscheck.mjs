#!/usr/bin/env node
// A second opinion from two other projects. Not run in CI:
//   node tools/crosscheck.mjs <firewallintentconverter checkout> <packetwalk checkout>
// Both are trusted local checkouts: their code is imported and run.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import vm from 'node:vm';

import { formatIp } from '../src/ip.js';
import { pairLinks } from '../src/links.js';
import { outcomeOf } from '../src/oracle.js';
import { readConfig } from '../src/readers/index.js';
import { SAMPLES, packets } from '../tests/mutate.mjs';

const PACKETS = 20_000;
const PARSERS = new Map([
  ['srx', ['srx-parser.js', 'parseSrxConfig', 'srx']],
  ['fortigate', ['fortigate-parser.js', 'parseFortigateConfig', 'fortigate']],
  ['panos', ['panos-parser.js', 'parsePanosConfig', 'panos']],
  ['cisco_asa', ['cisco-asa-parser.js', 'parseCiscoAsaConfig', 'asa']],
]);

const [converter, packetwalk] = process.argv.slice(2).map((path) => resolve(path));
if (!converter || !packetwalk) {
  console.error('usage: node tools/crosscheck.mjs <firewallintentconverter> <packetwalk>');
  process.exit(3);
}
const load = (root, path) => import(pathToFileURL(join(root, path)).href);
let disagreements = 0;

// ---- Counts, against firewallintentconverter ----

const source = readFileSync(join(converter, 'public/components/sample-configs.jsx'), 'utf8');
const body = source.slice(source.indexOf('{', source.indexOf('SAMPLE_CONFIGS'))).replace(/;\s*$/, '');
const theirSamples = Object.entries(vm.runInNewContext(`(${body})`, Object.create(null), { timeout: 5000 }))
  .filter(([, sample]) => PARSERS.has(sample.vendor))
  .map(([key, sample]) => ({ name: `converter ${key}`, vendor: sample.vendor, text: sample.xml || sample.text }));
const ourSamples = SAMPLES.map(({ file, text }) => {
  const vendor = file.includes('.srx.') ? 'srx' : file.includes('forti') ? 'fortigate' : file.includes('panos') ? 'panos' : 'cisco_asa';
  return { name: file, vendor, text };
});

/** Read it; where the reader asks for a context, take the first. */
function readAny(text, vendor) {
  try {
    return readConfig(text, { vendor });
  } catch (error) {
    if (!error.contexts?.length) throw error;
    return readConfig(text, { vendor, context: error.contexts[0] });
  }
}

/**
 * The converter's PAN-OS samples mostly name interfaces in zones and never define them, which no firewall exports and
 * samewall refuses. Define the missing ones, so that their rules are still counted.
 */
function withInterfaces(text) {
  if (/<interface>\s*<ethernet>/.test(text)) return text;
  const named = new Set([...text.matchAll(/<member>(ethernet\d+\/\d+)<\/member>/g)].map((match) => match[1]));
  const entries = [...named].map((name, index) => `<entry name="${name}"><layer3><ip><entry name="10.250.${index}.1/24"/></ip></layer3></entry>`);
  const block = `<interface><ethernet>${entries.join('')}</ethernet></interface>`;
  // Zones and routing protocols have a <network> of their own; the device's holds these.
  return text.replace(/<network>(?=\s*<(?:profiles|virtual-router)>)/, (tag) => tag + block);
}

/** Read every context: theirs counts the whole file, ours one context at a time. */
function readAll(text, vendor) {
  try {
    return [readConfig(text, { vendor })];
  } catch (error) {
    if (!error.contexts?.length) throw error;
    return error.contexts.flatMap((context) => {
      try {
        return [readConfig(text, { vendor, context })];
      } catch (inner) {
        // The root beside logical systems, or a virtual router with no interface, holds nothing to read.
        // A rule only it had would still show as a count that differs.
        if (/^No (security zone|layer 3 interface)/.test(inner.message)) return [];
        throw inner;
      }
    });
  }
}

/**
 * Differences that are understood, by sample, with the exact result they explain.
 * Anything else, including another number or message for the same sample, still fails.
 */
const KNOWN = new Map([
  ['converter fortigate_basic', ['not read: The config is cut off: a "config" or "edit" block is never closed with "end".',
    'the sample closes two "config redistribute" blocks with "next", which FortiOS does not']],
  ['converter fortigate_multivdom', ['not read: Line 67 is outside any "config" block. The config is cut or is not a FortiGate config.',
    'the sample closes "config vdom" after its first VDOM and does not open it again']],
  ['converter cisco_basic', ['not read: This is the system configuration of a firewall in multiple-context mode. Paste the running config of one context (admin, DMZ-CTX).',
    'samewall reads one context, not a system configuration (docs/limits/asa.md)']],
  ['converter srx_tenants', ['not read: This config uses tenant systems, which samewall does not read.',
    'tenant systems are out of scope (docs/limits/srx.md)']],
  ['office.asa.cfg', ['rules 17 / 17, NAT 4 / 6',
    'the converter skips the two object NAT rules with "service", and warns that it does']],
  ['packets: converter srx_logicalsystems', ['not read by samewall: No security zone with an interface was found. Paste the whole output of "show configuration".',
    'the first context is the empty root, and packetwalk does not read logical systems']],
  ['packets: converter srx_tenants', ['not read by samewall: This config uses tenant systems, which samewall does not read.',
    'tenant systems are out of scope (docs/limits/srx.md)']],
]);

/** Print a result that is not agreement. It fails the run unless it is exactly the known one. */
function differs(key, label, result) {
  const [expected, why] = KNOWN.get(key) ?? [];
  if (result !== expected) disagreements++;
  console.log(`  ${result === expected ? '~' : '≠'} ${label}: ${result}${result === expected ? ` (known: ${why})` : ''}`);
}

/** How many config statements a list of model rules came from: one rule may be read as several. */
const distinct = (rules) => new Set(rules.filter((rule) => rule.lines.length).map((rule) => rule.lines[0])).size;

console.log('Counts: rules and NAT rules, theirs / ours. Objects cannot be compared: our model holds resolved values only.');
for (const sample of [...theirSamples, ...ourSamples]) {
  const [file, name, vendor] = PARSERS.get(sample.vendor);
  let theirs;
  let ours;
  try {
    theirs = (await load(converter, `src/parsers/${file}`))[name](sample.text);
    theirs = theirs.intermediateConfig ?? theirs.config ?? theirs;
    ours = readAll(vendor === 'panos' ? withInterfaces(sample.text) : sample.text, vendor);
  } catch (error) {
    differs(sample.name, sample.name, `not read: ${error.message.split('\n')[0]}`);
    continue;
  }
  // Theirs lists the implicit default as rules; our later stages are reverse-path and outbound checks, not config rules.
  const every = ours.flatMap((firewall) => firewall.stages.flatMap((stage) => stage.rules));
  // Ours holds no disabled rule: it decides nothing. Only PAN-OS theirs sets the flag from the config alone; their
  // FortiGate parser also sets it on a rule it cannot convert.
  const rules = [theirs.security_policies.filter((rule) => !rule.name.startsWith('Implicit:') && !(vendor === 'panos' && rule.disabled)).length, distinct(ours.flatMap((firewall) => firewall.stages[0].rules))];
  const nat = [theirs.nat_rules.length, distinct([...ours.flatMap((firewall) => [...firewall.dnat, ...firewall.snat]), ...every.filter((rule) => rule.snat && rule.snat.kind !== 'none')])];
  const unknown = ours.flatMap((firewall) => firewall.notUnderstood).length + every.filter((rule) => rule.unread.length).length;
  const counts = `rules ${rules.join(' / ')}, NAT ${nat.join(' / ')}`;
  const note = unknown ? `, ${unknown} statements or rules we did not understand` : '';
  if (rules[0] === rules[1] && nat[0] === nat[1]) console.log(`  = ${sample.name}: ${counts}${note}`);
  else differs(sample.name, sample.name, counts);
}

// ---- Single SRX packets, against packetwalk ----

const { parse } = await load(packetwalk, 'src/junos.js');
const { walk } = await load(packetwalk, 'src/walk.js');
const { SAMPLE_CONFIG } = await load(packetwalk, 'src/sample.js');
const srxSamples = [
  ...ourSamples.filter((sample) => sample.vendor === 'srx'),
  { name: 'packetwalk sample', text: SAMPLE_CONFIG },
  ...theirSamples.filter((sample) => sample.vendor === 'srx'),
];

/** Our outcome in packetwalk's terms. */
function ourAnswer(firewall, names, family, packet, outcome) {
  if (outcome.kind === 'drop') return 'dropped';
  if (outcome.kind === 'self') return 'host';
  if (outcome.kind === 'same-link') return 'same-link';
  const to = formatIp({ family, value: packet.destination + outcome.destination.offset });
  const from = outcome.source.startsWith('+') ? formatIp({ family, value: packet.source + BigInt(outcome.source.slice(1)) }) : outcome.source || formatIp({ family, value: packet.source });
  return `through ${names[outcome.egress]} to ${to}:${packet.protocol === 1 || packet.protocol === 58 ? '-' : packet.destinationPort + outcome.destination.portOffset} from ${from}`;
}

console.log(`\nPackets: up to ${PACKETS} per SRX config.`);
for (const sample of srxSamples) {
  let firewall;
  try {
    firewall = readAny(sample.text, 'srx');
  } catch (error) {
    differs(`packets: ${sample.name}`, sample.name, `not read by samewall: ${error.message}`);
    continue;
  }
  const theirs = parse(sample.text);
  const table = pairLinks(firewall, firewall, []);
  const names = table.rows.map((row) => row.left);
  const tally = { agreed: 0, unknown: 0, hostInbound: 0, sameLink: 0 };
  const differences = new Map();
  for (const family of [4, 6]) {
    const next = packets([{ firewall, ids: table.leftId }], table, family, family * 101);
    for (let i = 0; i < PACKETS / 2; i++) {
      const packet = next();
      const protocol = { 1: 'icmp', 58: 'icmp', 6: 'tcp', 17: 'udp' }[packet.protocol];
      if (!protocol) continue;
      // packetwalk's ICMP is an echo request, and its ports start at 1.
      if (protocol === 'icmp') packet.destinationPort = family === 4 ? 2048 : 32768;
      else if (!packet.destinationPort || !packet.sourcePort) continue;
      const input = {
        sourceIp: formatIp({ family, value: packet.source }), destIp: formatIp({ family, value: packet.destination }),
        protocol, destPort: packet.destinationPort, sourcePort: packet.sourcePort, ingress: names[packet.ingress],
      };
      const walked = walk(theirs, input);
      if (walked.verdict === 'unknown') { tally.unknown++; continue; }
      // Our outcome is settled only if it needed no condition and no unknown egress.
      let asked = false;
      packet.conditions = { get: () => { asked = true; return false; } };
      const { outcome, egressReason } = outcomeOf(firewall, 'left', table.leftId, packet);
      if (egressReason || asked) { tally.unknown++; continue; }
      const out = walked.packetOut;
      const theirAnswer = walked.verdict === 'through'
        ? `through ${out.egress} to ${out.destIp}:${protocol === 'icmp' ? '-' : out.destPort} from ${out.sourceIp}`
        : walked.verdict;
      const mine = ourAnswer(firewall, names, family, packet, outcome);
      // samewall does not compare traffic that leaves by the link it came in on.
      if (mine === 'same-link' && theirAnswer === 'dropped') tally.sameLink++;
      // Nor what becomes of traffic for the firewall itself: packetwalk also drops it on an unzoned or wrong-version link.
      else if (mine === 'host' && theirAnswer === 'dropped') tally.hostInbound++;
      else if (mine === theirAnswer) tally.agreed++;
      else {
        const kind = `packetwalk "${walked.verdict}", samewall "${mine.split(' ')[0]}": ${walked.summary}`;
        if (!differences.has(kind)) differences.set(kind, { count: 0, input, mine, theirAnswer });
        differences.get(kind).count++;
      }
    }
  }
  const total = [...differences.values()].reduce((sum, each) => sum + each.count, 0);
  disagreements += total;
  console.log(`  ${sample.name}: ${tally.agreed} agree, ${total} disagree, ${tally.unknown} not settled by one of the two, ${tally.hostInbound} for the firewall itself and ${tally.sameLink} same-link (not compared)`);
  for (const [kind, { count, input, mine, theirAnswer }] of [...differences].slice(0, 8)) {
    console.log(`    ${count}× ${kind}\n       ${JSON.stringify(input)}\n       samewall: ${mine}\n       packetwalk: ${theirAnswer}`);
  }
}
process.exitCode = disagreements ? 1 : 0;
