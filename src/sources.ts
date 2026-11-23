import { parseCidr } from './ip.ts';

// Where relay address lists come from. A RangeSource is the seam: anything that
// can produce a list of CIDRs for one kind of relay. Apple's published list is
// the one real backend.

export type RelayKind = 'icloud-private-relay';

export interface RangeSource {
  /** Shown in status and errors, e.g. "apple-egress". */
  readonly name: string;
  /** What a match against this source means. */
  readonly kind: RelayKind;
  /** Resolves to the source's current CIDRs. Rejects on any failure; never returns a partial list. */
  load(signal?: AbortSignal): Promise<string[]>;
}

/** Apple's documented list of iCloud Private Relay egress addresses. */
export const APPLE_EGRESS_URL = 'https://mask-api.icloud.com/egress-ip-ranges.csv';

/**
 * Parses Apple's CSV: one row per block, `cidr,country,region,city,` with no
 * header. Only the first column matters here. Throws on a malformed row.
 */
export function parseAppleEgressCsv(csv: string): string[] {
  const cidrs: string[] = [];
  const lines = csv.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.trim() === '') continue;
    const cidr = line.split(',')[0]!.trim();
    try {
      parseCidr(cidr);
    } catch {
      throw new Error(`Apple egress list line ${i + 1} has no valid CIDR: ${JSON.stringify(line.slice(0, 200))}`);
    }
    cidrs.push(cidr);
  }
  return cidrs;
}

export interface AppleEgressOptions {
  url?: string;
  fetch?: typeof fetch;
  /**
   * Fewer rows than this means the download is broken, not that Apple shrank
   * its network: the list has held well over 100,000 rows since 2021.
   */
  minRows?: number;
}

export function appleEgressSource(options: AppleEgressOptions = {}): RangeSource {
  const url = options.url ?? APPLE_EGRESS_URL;
  const minRows = options.minRows ?? 10_000;
  const doFetch = options.fetch ?? fetch;
  return {
    name: 'apple-egress',
    kind: 'icloud-private-relay',
    async load(signal) {
      const res = await doFetch(url, signal ? { signal } : {});
      if (!res.ok) throw new Error(`Apple egress list: HTTP ${res.status} from ${url}`);
      const cidrs = parseAppleEgressCsv(await res.text());
      if (cidrs.length < minRows) {
        throw new Error(`Apple egress list: only ${cidrs.length} rows from ${url} (expected at least ${minRows})`);
      }
      return cidrs;
    },
  };
}
