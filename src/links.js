// Which link on the left is which link on the right. Never paired by guess: in doubt, how is null.

import { rangeOf } from './ip.js';

/**
 * Read the link map: "old = new" per line, "name = none" for gone on purpose, # starts a comment line.
 * @returns {{entries: {left: string, right: string|null, line: number}[], problems: {line: number}[]}}  a problem names no text: the map may be a config passed by mistake
 */
export function parseMap(text) {
  const entries = [];
  const problems = [];
  String(text ?? '').split('\n').forEach((raw, index) => {
    const line = index + 1;
    const content = raw.trim(); // trim also removes a byte order mark and \r
    if (content === '' || content.startsWith('#')) return;
    const parts = content.split('=').map((part) => part.trim());
    if (parts.length !== 2 || !parts[0] || !parts[1] || parts[0] === 'none') {
      problems.push({ line });
      return;
    }
    entries.push({ left: parts[0], right: parts[1] === 'none' ? null : parts[1], line });
  });
  return { entries, problems };
}

/** Names that a rule, route or NAT rule mentions. */
function namedLinks(firewall) {
  const lists = [
    ...firewall.routes.map((route) => [route.out]),
    ...firewall.dnat.flatMap((rule) => [rule.in, rule.originalOut, [rule.forcesOut]]),
    ...firewall.snat.flatMap((rule) => [rule.in, rule.out]),
    ...firewall.stages.flatMap((stage) => [...stage.rules, ...stage.otherwise]).flatMap((rule) => [rule.in, rule.out]),
  ];
  return new Set(lists.filter((list) => list !== 'any').flat());
}

/** The subnets a link is connected to, as text. Link-local ones are on every link, so they identify none. */
function subnetsOf(link) {
  if (!link.enabled) return [];
  return link.addresses
    .filter(({ family, value }) => !(family === 6 && value >> 118n === 0x3fan))
    .map((address) => `${address.family} ${rangeOf(address).low}/${address.length}`);
}

const shareSubnet = (one, other) => {
  const subnets = new Set(subnetsOf(one));
  return subnetsOf(other).some((subnet) => subnets.has(subnet));
};

/**
 * Pair the links of two firewalls: the user's map, then the same name (same vendor), then the same subnet.
 * @returns {{rows: {id: number, left: string|null, right: string|null, how: 'map'|'name'|'subnet'|'gone'|null}[],
 *            leftId: Map<string, number>, rightId: Map<string, number>, problems: string[]}}
 */
export function pairLinks(left, right, entries) {
  const sides = [left, right].map((firewall) => {
    const named = namedLinks(firewall);
    return {
      links: new Map(firewall.links.map((link) => [link.name, link])),
      relevant: (link) => named.has(link.name) || (link.enabled && (link.addresses.length > 0 || link.dynamicAddress || Boolean(link.zone))),
      done: new Set(),
      held: new Set(), // the map says something about it that cannot be followed
    };
  });
  const [old, fresh] = sides;
  const found = []; // [leftName, rightName, how]
  const problems = [];
  const add = (leftName, rightName, how) => {
    found.push([leftName, rightName, how]);
    if (leftName !== null) old.done.add(leftName);
    if (rightName !== null) fresh.done.add(rightName);
  };

  // A "none" line names the old config's link, or the new one's if only that has the name. Settle which before
  // counting, so that it collides with another line about the same link.
  const unique = [...new Map(entries.map((entry) => [JSON.stringify([entry.left, entry.right]), entry])).values()]
    .map(({ left: name, right: other, line }) => (other === null && !old.links.has(name) && fresh.links.has(name)
      ? { left: null, right: name, line }
      : { left: name, right: other, line }));
  const count = (key, name) => (name === null ? 0 : unique.filter((entry) => entry[key] === name).length);
  for (const entry of unique) {
    const complain = (why) => {
      problems.push(`line ${entry.line} of the link map: ${why}`);
      if (entry.left !== null) old.held.add(entry.left);
      if (entry.right !== null) fresh.held.add(entry.right);
    };
    if (count('left', entry.left) > 1 || count('right', entry.right) > 1) complain('a link appears on more than one line');
    else if (entry.left !== null && !old.links.has(entry.left)) {
      complain(entry.right === null ? 'neither config has a link of that name' : 'the old config has no link of that name');
    } else if (entry.right !== null && !fresh.links.has(entry.right)) complain('the new config has no link of that name');
    else add(entry.left, entry.right, entry.left === null || entry.right === null ? 'gone' : 'map');
  }

  const open = (side) => [...side.links.values()].filter((link) => !side.done.has(link.name));
  const free = (side, link) => !side.done.has(link.name) && !side.held.has(link.name);

  if (left.vendor === right.vendor) {
    for (const link of open(old)) {
      const twin = fresh.links.get(link.name);
      if (twin && free(old, link) && free(fresh, twin) && (old.relevant(link) || fresh.relevant(twin))) add(link.name, twin.name, 'name');
    }
  }

  // Candidates are counted before any of them is taken, so the order of the links cannot decide.
  const leftOpen = open(old);
  const rightOpen = open(fresh);
  const bySubnet = [];
  for (const link of leftOpen) {
    const candidates = rightOpen.filter((other) => shareSubnet(link, other));
    if (candidates.length !== 1) continue;
    const [other] = candidates;
    if (leftOpen.filter((each) => shareSubnet(each, other)).length !== 1) continue;
    if (free(old, link) && free(fresh, other)) bySubnet.push([link.name, other.name]);
  }
  for (const [leftName, rightName] of bySubnet) add(leftName, rightName, 'subnet');

  for (const link of open(old)) if (old.relevant(link)) add(link.name, null, null);
  for (const link of open(fresh)) if (fresh.relevant(link)) add(null, link.name, null);

  if (found.length > 255) throw new Error('cannot compare: more than 255 links');
  // Left file order first, then links only the right has, so ids do not depend on how a pair was found.
  const order = [...old.links.keys()];
  const rank = ([leftName]) => (leftName === null ? order.length : order.indexOf(leftName));
  const rows = found.sort((one, other) => rank(one) - rank(other)).map(([leftName, rightName, how], id) => ({ id, left: leftName, right: rightName, how }));
  const ids = (key) => new Map(rows.filter((row) => row[key] !== null).map((row) => [row[key], row.id]));
  return { rows, leftId: ids('left'), rightId: ids('right'), problems };
}
