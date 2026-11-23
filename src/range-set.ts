import { parseCidr, parseIp } from './ip.ts';

// A set of IP ranges, merged and sorted so a lookup is a binary search.
// Apple's list has about 285,000 rows; merged, that is about 3,400 IPv4 and
// 10,600 IPv6 ranges.

/** The compact form a RangeSet serializes to, e.g. to cache in a key-value store. */
export interface SerializedRangeSet {
  version: 1;
  /** IPv4 ranges as [start, end] pairs, inclusive. */
  v4: [number, number][];
  /** IPv6 ranges as [start, end] pairs of hex strings, inclusive. */
  v6: [string, string][];
}

function merge<T extends number | bigint>(ranges: [T, T][], next: (value: T) => T): [T, T][] {
  ranges.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const out: [T, T][] = [];
  for (const [start, end] of ranges) {
    const last = out[out.length - 1];
    // Adjacent ranges merge too: the next one starts right after the last ends.
    if (last && start <= next(last[1])) {
      if (end > last[1]) last[1] = end;
    } else {
      out.push([start, end]);
    }
  }
  return out;
}

function search<T extends number | bigint>(ranges: [T, T][], value: T): boolean {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const range = ranges[mid]!;
    if (value < range[0]) hi = mid - 1;
    else if (value > range[1]) lo = mid + 1;
    else return true;
  }
  return false;
}

export class RangeSet {
  private constructor(
    private readonly v4: [number, number][],
    private readonly v6: [bigint, bigint][],
  ) {}

  /** Throws on the first malformed CIDR, naming it. */
  static fromCidrs(cidrs: Iterable<string>): RangeSet {
    const v4: [number, number][] = [];
    const v6: [bigint, bigint][] = [];
    for (const cidr of cidrs) {
      const block = parseCidr(cidr);
      if (block.version === 4) v4.push([block.start as number, block.end as number]);
      else v6.push([block.start as bigint, block.end as bigint]);
    }
    return new RangeSet(
      merge(v4, n => n + 1),
      merge(v6, n => n + 1n),
    );
  }

  static deserialize(data: SerializedRangeSet): RangeSet {
    if (data.version !== 1) throw new Error(`Unknown RangeSet format version: ${String(data.version)}`);
    return new RangeSet(
      data.v4.map(([s, e]) => [s, e]),
      data.v6.map(([s, e]) => [BigInt('0x' + s), BigInt('0x' + e)]),
    );
  }

  serialize(): SerializedRangeSet {
    return {
      version: 1,
      v4: this.v4.map(([s, e]) => [s, e]),
      v6: this.v6.map(([s, e]) => [s.toString(16), e.toString(16)]),
    };
  }

  /** False for anything that isn't an IP address. */
  has(ip: string): boolean {
    const parsed = parseIp(ip);
    if (parsed === null) return false;
    return parsed.version === 4 ? search(this.v4, parsed.value) : search(this.v6, parsed.value);
  }

  get size(): { v4: number; v6: number } {
    return { v4: this.v4.length, v6: this.v6.length };
  }
}
