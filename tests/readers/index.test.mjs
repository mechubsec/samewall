import test from 'node:test';
import assert from 'node:assert/strict';
import { detectVendor, readConfig } from '../../src/readers/index.js';
import { ReaderError } from '../../src/model.js';

const SAMPLES = {
  srx: ['set system host-name a\nset security zones security-zone trust interfaces ge-0/0/1.0', 'security {\n    zones {\n    }\n}', 'user@srx> show configuration | display set\r\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24'],
  fortigate: ['config system global\n    set hostname "a"\nend', '#config-version=FGT60F-7.4.3-FW\nconfig firewall policy\nend'],
  panos: ['<?xml version="1.0"?>\n<config version="11.0.0"><devices><entry name="localhost.localdomain"/></devices></config>'],
  asa: [': Saved\nASA Version 9.18(2)\nhostname a', 'interface GigabitEthernet0/0\n nameif outside\n security-level 0'],
};

test('detectVendor knows each vendor', () => {
  for (const [vendor, texts] of Object.entries(SAMPLES)) for (const text of texts) assert.equal(detectVendor(text), vendor, text);
  assert.equal(detectVendor('\uFEFF<config><devices></devices></config>'), 'panos');
});

test('detectVendor refuses what is not a config', () => {
  assert.equal(detectVendor(''), null);
  assert.equal(detectVendor('Dec 24 10:00:01 host sshd[12]: Accepted publickey for user from 192.0.2.1\nDec 24 10:00:02 host kernel: set system clock'), null);
  assert.equal(detectVendor('<!DOCTYPE html>\n<html><head><style>body { color: red }</style></head></html>'), null);
});

test('readConfig refuses an unknown text and cleans a byte order mark and CRLF', () => {
  assert.throws(() => readConfig('hello'), (error) => error instanceof ReaderError
    && error.message === 'This does not look like a config from Juniper SRX, FortiGate, PAN-OS or Cisco ASA.');
  const firewall = readConfig('\uFEFFset system host-name a\r\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\r\nset security zones security-zone trust interfaces ge-0/0/0.0\r\n');
  assert.equal(firewall.vendor, 'srx');
  assert.equal(firewall.name, 'a');
});
