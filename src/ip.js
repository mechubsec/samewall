// Addresses as {family, value: BigInt}. Taken from packetwalk (MIT, same author).

/** Address width in bits for an IP version. */
export const widthOf = (family) => (family === 4 ? 32 : 128);

function parseV4(text) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!match || match.slice(1).some((octet) => Number(octet) > 255)) return null;
  return match.slice(1).reduce((value, octet) => (value << 8n) | BigInt(octet), 0n);
}

function parseV6(text) {
  let body = text;
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(body);
  if (tail) {
    const embedded = parseV4(tail[2]);
    if (embedded === null) return null;
    body = `${tail[1]}${(embedded >> 16n).toString(16)}:${(embedded & 0xffffn).toString(16)}`;
  }
  const halves = body.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array(missing).fill('0'), ...rest];
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return null;
  return groups.reduce((value, group) => (value << 16n) | BigInt(`0x${group}`), 0n);
}

/** Parse an IPv4 or IPv6 address into {family, value}, or null. */
export function parseIp(text) {
  if (typeof text !== 'string') return null;
  const family = text.includes(':') ? 6 : 4;
  const value = family === 6 ? parseV6(text) : parseV4(text);
  return value === null ? null : { family, value };
}

/** Parse "address[/length]" into {family, value, length}, or null. */
export function parsePrefix(text) {
  const [address, length, extra] = String(text ?? '').split('/');
  const ip = parseIp(address);
  if (!ip || extra !== undefined) return null;
  const bits = ip.family === 4 ? 32 : 128;
  if (length !== undefined && !(/^\d+$/.test(length) && Number(length) <= bits)) return null;
  return { ...ip, length: length === undefined ? bits : Number(length) };
}

/** Write an address the usual way (RFC 5952 for IPv6). */
export function formatIp({ family, value }) {
  if (family === 4) return [24n, 16n, 8n, 0n].map((shift) => String((value >> shift) & 0xffn)).join('.');
  const groups = Array.from({ length: 8 }, (_, i) => ((value >> BigInt(112 - 16 * i)) & 0xffffn).toString(16));
  let best = { start: 0, length: 1 };
  for (let i = 0; i < 8; i++) {
    let end = i;
    while (end < 8 && groups[end] === '0') end++;
    if (end - i > best.length) best = { start: i, length: end - i };
  }
  if (best.length < 2) return groups.join(':');
  return `${groups.slice(0, best.start).join(':')}::${groups.slice(best.start + best.length).join(':')}`;
}

/** The range a prefix covers: {family, low, high}. Host bits in the prefix are ignored. */
export function rangeOf({ family, value, length }) {
  const hostBits = BigInt(widthOf(family) - length);
  const low = (value >> hostBits) << hostBits;
  return { family, low, high: low + (1n << hostBits) - 1n };
}

/** Split an inclusive range into aligned blocks: [{low, bits}], where bits is the number of free low bits. */
export function blocksOf({ family, low, high }) {
  const blocks = [];
  let at = low;
  while (at <= high) {
    let bits = 0;
    while (bits < widthOf(family)) {
      const size = 1n << BigInt(bits + 1);
      if (at % size !== 0n || at + size - 1n > high) break;
      bits++;
    }
    blocks.push({ low: at, bits });
    at += 1n << BigInt(bits);
  }
  return blocks;
}

/** Write a range as "a.b.c.d/len" when it is one block, a single address, or "low-high". */
export function formatRange({ family, low, high }) {
  if (low === high) return formatIp({ family, value: low });
  const blocks = blocksOf({ family, low, high });
  if (blocks.length === 1) return `${formatIp({ family, value: low })}/${widthOf(family) - blocks[0].bits}`;
  return `${formatIp({ family, value: low })}-${formatIp({ family, value: high })}`;
}
