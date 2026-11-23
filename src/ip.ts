// IP address and CIDR parsing. IPv4 addresses become numbers (0 to 2^32-1),
// IPv6 addresses become bigints (0 to 2^128-1). An IPv4-mapped IPv6 address
// (::ffff:1.2.3.4) is treated as the IPv4 address it carries, because that is
// how a dual-stack server often reports an IPv4 client.

export type ParsedIp = { version: 4; value: number } | { version: 6; value: bigint };

export interface ParsedCidr {
  version: 4 | 6;
  /** First address in the block. */
  start: number | bigint;
  /** Last address in the block, inclusive. */
  end: number | bigint;
}

export function parseIpv4(text: string): number | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const v = Number(part);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

export function parseIpv6(text: string): bigint | null {
  // A zone index (fe80::1%en0) names an interface, not part of the address.
  const address = text.split('%')[0] ?? '';
  if (address.length === 0) return null;

  let groups: string[];
  const halves = address.split('::');
  if (halves.length > 2) return null;

  // An embedded IPv4 tail (::ffff:1.2.3.4, 64:ff9b::1.2.3.4) fills the last two groups.
  const expand = (part: string): string[] | null => {
    if (part === '') return [];
    const pieces = part.split(':');
    const last = pieces[pieces.length - 1] ?? '';
    if (last.includes('.')) {
      const v4 = parseIpv4(last);
      if (v4 === null) return null;
      pieces.splice(pieces.length - 1, 1, (v4 >>> 16).toString(16), (v4 & 0xffff).toString(16));
    }
    return pieces;
  };

  if (halves.length === 2) {
    const head = expand(halves[0] ?? '');
    const tail = expand(halves[1] ?? '');
    if (head === null || tail === null) return null;
    // An embedded IPv4 is only allowed at the very end.
    if ((halves[0] ?? '').includes('.')) return null;
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...Array<string>(missing).fill('0'), ...tail];
  } else {
    const all = expand(address);
    if (all === null) return null;
    groups = all;
  }
  if (groups.length !== 8) return null;

  let n = 0n;
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    n = (n << 16n) | BigInt(parseInt(group, 16));
  }
  return n;
}

export function parseIp(text: string): ParsedIp | null {
  const trimmed = text.trim();
  // A bracketed IPv6 literal, as it appears in URLs and some proxy headers.
  const bare = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed;
  if (bare.includes(':')) {
    const v6 = parseIpv6(bare);
    if (v6 === null) return null;
    // ::ffff:0:0/96: the top 80 bits are zero and the next 16 are all ones.
    if (v6 >> 32n === 0xffffn) {
      return { version: 4, value: Number(v6 & 0xffffffffn) };
    }
    return { version: 6, value: v6 };
  }
  const v4 = parseIpv4(bare);
  return v4 === null ? null : { version: 4, value: v4 };
}

/** Parses "1.2.3.0/24" or "2001:db8::/32". A bare address is a single-address block. Throws on malformed input. */
export function parseCidr(text: string): ParsedCidr {
  const [addressText, prefixText, extra] = text.trim().split('/');
  if (extra !== undefined || addressText === undefined) throw new Error(`Invalid CIDR: ${JSON.stringify(text)}`);
  const ip = parseIp(addressText);
  if (ip === null) throw new Error(`Invalid CIDR address: ${JSON.stringify(text)}`);
  const bits = ip.version === 4 ? 32 : 128;
  if (prefixText !== undefined && !/^\d{1,3}$/.test(prefixText)) {
    throw new Error(`Invalid CIDR prefix: ${JSON.stringify(text)}`);
  }
  const prefix = prefixText === undefined ? bits : Number(prefixText);
  if (prefix > bits) throw new Error(`CIDR prefix longer than the address: ${JSON.stringify(text)}`);

  if (ip.version === 4) {
    const hostBits = 32 - prefix;
    const size = 2 ** hostBits;
    const start = Math.floor(ip.value / size) * size;
    return { version: 4, start, end: start + size - 1 };
  }
  const hostBits = BigInt(128 - prefix);
  const hostMask = (1n << hostBits) - 1n;
  const start = ip.value & ~hostMask;
  return { version: 6, start, end: start | hostMask };
}
