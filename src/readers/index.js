import { ReaderError, checkModel } from '../model.js';
import { readAsa } from './asa.js';
import { readFortigate } from './fortigate.js';
import { readPanos } from './panos.js';
import { readSrx } from './srx.js';

const READERS = new Map([['srx', readSrx], ['fortigate', readFortigate], ['panos', readPanos], ['asa', readAsa]]);

const clean = (text) => String(text).replace(/^\uFEFF/, '').replace(/\r/g, '');

/**
 * Which firewall a config is from, judged by its shape.
 * @returns {'srx'|'fortigate'|'panos'|'asa'|null}
 */
export function detectVendor(text) {
  const body = clean(text);
  if (body.trimStart().startsWith('<')) return /<config[\s>]/.test(body) && /<(devices|shared|mgt-config)[\s/>]/.test(body) ? 'panos' : null;
  if (/^#config-version=F/m.test(body) || /^\s*config (system|firewall|router|vpn|vdom|global)\b[^{}\n]*$/m.test(body)) return 'fortigate';
  if (/^(ASA Version |: Saved)/m.test(body) || (/^interface \S/m.test(body) && /^(\s+nameif |access-list \S+ (extended|remark) |access-group )/m.test(body))) return 'asa';
  if (/^(?:\s*[\w.-]+@[\w.-]+[>#]\s*)?(set|deactivate) (version|groups|system|security|interfaces|applications|routing-options|routing-instances|logical-systems)\s/m.test(body)) return 'srx';
  if (/^(security|interfaces|routing-options|routing-instances|logical-systems|applications)\s*\{/m.test(body)) return 'srx';
  return null;
}

/**
 * Read a config into a checked Firewall.
 * @param {string} text
 * @param {{vendor?: string, context?: string}} [options]
 * @throws {ReaderError}
 */
export function readConfig(text, { vendor, context } = {}) {
  const body = clean(text);
  const read = READERS.get(vendor ?? detectVendor(body));
  if (!read) throw new ReaderError('This does not look like a config from Juniper SRX, FortiGate, PAN-OS or Cisco ASA.');
  return checkModel(read(body, { context }));
}
