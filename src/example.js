// An invented branch office, as a FortiGate config and as the SRX config that replaced it.
// Two mistakes are planted in the SRX one: rule users-dns lost DNS over TCP, and the printer address is a /24, not one host.

const interfaces = [
  ['wan1', '203.0.113.2 255.255.255.252'],
  ['internal1', '10.20.10.1 255.255.255.0'],
  ['internal2', '10.20.20.1 255.255.255.0'],
  ['dmz', '10.20.30.1 255.255.255.0'],
];

const addresses = [
  ['users-net', '10.20.10.0 255.255.255.0'],
  ['guest-net', '10.20.20.0 255.255.255.0'],
  ['dns-server', '10.20.30.53 255.255.255.255'],
  ['web-server', '10.20.30.80 255.255.255.255'],
  ['mail-server', '10.20.30.25 255.255.255.255'],
  ['printer', '10.20.30.90 255.255.255.255'],
  ['admin-pc', '10.20.10.10 255.255.255.255'],
];

// name, from, to, source, destination, services, action
const policies = [
  ['users-web', 'internal1', 'wan1', 'users-net', 'all', ['HTTP', 'HTTPS'], 'accept'],
  ['users-dns', 'internal1', 'dmz', 'users-net', 'dns-server', ['DNS'], 'accept'],
  ['users-intranet', 'internal1', 'dmz', 'users-net', 'web-server', ['HTTPS'], 'accept'],
  ['users-mail', 'internal1', 'dmz', 'users-net', 'mail-server', ['SMTP'], 'accept'],
  ['users-print', 'internal1', 'dmz', 'users-net', 'printer', ['HTTPS'], 'accept'],
  ['users-ping', 'internal1', 'wan1', 'users-net', 'all', ['PING'], 'accept'],
  ['admin-ssh', 'internal1', 'dmz', 'admin-pc', 'all', ['SSH'], 'accept'],
  ['guest-web', 'internal2', 'wan1', 'guest-net', 'all', ['HTTP', 'HTTPS'], 'accept'],
  ['guest-dns', 'internal2', 'wan1', 'guest-net', 'all', ['DNS'], 'accept'],
  ['dns-out', 'dmz', 'wan1', 'dns-server', 'all', ['DNS'], 'accept'],
  ['mail-out', 'dmz', 'wan1', 'mail-server', 'all', ['SMTP'], 'accept'],
  ['time-out', 'dmz', 'wan1', 'all', 'all', ['NTP'], 'accept'],
];

const quoted = (names) => names.map((name) => `"${name}"`).join(' ');

/** The old firewall. */
export const EXAMPLE_LEFT = [
  '#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin',
  'config system global',
  '    set hostname "branch-old"',
  'end',
  'config system interface',
  ...interfaces.flatMap(([name, address]) => [`    edit "${name}"`, '        set vdom "root"', `        set ip ${address}`, '    next']),
  'end',
  'config firewall address',
  ...addresses.flatMap(([name, subnet]) => [`    edit "${name}"`, `        set subnet ${subnet}`, '    next']),
  'end',
  // NTP is spelled out, as a backup does: the reader will not guess what a bare name means.
  'config firewall service custom',
  '    edit "NTP"',
  '        set udp-portrange 123',
  '    next',
  'end',
  'config firewall policy',
  ...policies.flatMap(([name, from, to, source, destination, services, action], index) => [
    `    edit ${index + 1}`,
    `        set name "${name}"`,
    `        set srcintf "${from}"`,
    `        set dstintf "${to}"`,
    `        set srcaddr "${source}"`,
    `        set dstaddr "${destination}"`,
    `        set action ${action}`,
    '        set schedule "always"',
    `        set service ${quoted(services)}`,
    ...(to === 'wan1' ? ['        set nat enable'] : []),
    '    next',
  ]),
  'end',
  'config router static',
  '    edit 1',
  '        set gateway 203.0.113.1',
  '        set device "wan1"',
  '    next',
  'end',
  '',
].join('\n');

const ports = { wan1: 0, internal1: 1, internal2: 2, dmz: 3 };
const zones = { wan1: 'untrust', internal1: 'users', internal2: 'guest', dmz: 'dmz' };
const applications = { HTTP: ['junos-http'], HTTPS: ['junos-https'], DNS: ['junos-dns-udp', 'junos-dns-tcp'], SMTP: ['junos-smtp'], PING: ['junos-icmp-ping'], SSH: ['junos-ssh'], NTP: ['junos-ntp'] };
const slash = { '255.255.255.252': 30, '255.255.255.0': 24, '255.255.255.255': 32 };
const prefix = (text) => {
  const [address, mask] = text.split(' ');
  return `${address}/${slash[mask]}`;
};

/** The new firewall. */
export const EXAMPLE_RIGHT = [
  'set system host-name branch-new',
  ...interfaces.flatMap(([name, address]) => [
    `set interfaces ge-0/0/${ports[name]} unit 0 family inet address ${prefix(address)}`,
    `set security zones security-zone ${zones[name]} interfaces ge-0/0/${ports[name]}.0`,
  ]),
  ...addresses.map(([name, subnet]) => `set security address-book global address ${name} ${name === 'printer' ? '10.20.30.0/24' : prefix(subnet)}`),
  ...policies.flatMap(([name, from, to, source, destination, services]) => {
    const rule = `set security policies from-zone ${zones[from]} to-zone ${zones[to]} policy ${name}`;
    return [
      `${rule} match source-address ${source === 'all' ? 'any-ipv4' : source}`,
      `${rule} match destination-address ${destination === 'all' ? 'any-ipv4' : destination}`,
      ...services.flatMap((service) => applications[service])
        .filter((application) => !(name === 'users-dns' && application === 'junos-dns-tcp'))
        .map((application) => `${rule} match application ${application}`),
      `${rule} then permit`,
    ];
  }),
  ...['users', 'guest', 'dmz'].flatMap((zone) => [
    `set security nat source rule-set ${zone}-out from zone ${zone}`,
    `set security nat source rule-set ${zone}-out to zone untrust`,
    `set security nat source rule-set ${zone}-out rule all match source-address 0.0.0.0/0`,
    `set security nat source rule-set ${zone}-out rule all then source-nat interface`,
  ]),
  'set routing-options static route 0.0.0.0/0 next-hop 203.0.113.1',
  '',
].join('\n');
