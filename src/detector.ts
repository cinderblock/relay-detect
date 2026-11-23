import { parseIp } from './ip.ts';
import { RangeSet, type SerializedRangeSet } from './range-set.ts';
import { appleEgressSource, type RangeSource, type RelayKind } from './sources.ts';

// Says whether a client IP belongs to a known relay (iCloud Private Relay) or
// to one of your own networks. Built for the question "this request should
// have come from my site's network but didn't: why?"
//
// Long-running servers use RelayDetector.create(), which loads every source
// and then refreshes them on a timer. Platforms without a long-lived process
// (Cloudflare Workers) refresh on a schedule with loadSources() and store the
// serialized sets, then build a detector per request with fromSerialized().

export type NetworkKind = RelayKind | 'own-network' | 'unknown';

export interface Classification {
  kind: NetworkKind;
  /** The source that matched, or "own-network". Absent for "unknown". */
  source?: string;
}

export interface SourceStatus {
  name: string;
  kind: RelayKind;
  /** ISO-8601 UTC time of the last successful load. */
  loadedAt: string;
  ranges: { v4: number; v6: number };
  /** The last refresh failure, if the newest attempt failed. The previous list stays in use. */
  lastError?: string;
}

export interface SerializedSource {
  name: string;
  kind: RelayKind;
  loadedAt: string;
  ranges: SerializedRangeSet;
}

export interface DetectorOptions {
  /** Defaults to Apple's egress list alone. */
  sources?: RangeSource[];
  /** CIDRs of your own networks' public addresses, e.g. your site's WAN IP. */
  ownNetworks?: string[];
  /** Defaults to one day. 0 disables the timer. */
  refreshIntervalMs?: number;
  /** Called when a scheduled refresh fails. Defaults to console.error. */
  onRefreshError?: (error: Error, source: string) => void;
}

const DAY_MS = 24 * 60 * 60 * 1000;

interface LoadedSource {
  source: Pick<RangeSource, 'name' | 'kind'>;
  set: RangeSet;
  loadedAt: string;
  lastError?: string;
}

/** Loads every source. Rejects if any one fails, naming it. */
export async function loadSources(sources: RangeSource[], signal?: AbortSignal): Promise<SerializedSource[]> {
  return Promise.all(
    sources.map(async source => {
      let cidrs: string[];
      try {
        cidrs = await source.load(signal);
      } catch (error) {
        throw new Error(`relay-detect: loading ${source.name} failed: ${(error as Error).message}`, { cause: error });
      }
      return {
        name: source.name,
        kind: source.kind,
        loadedAt: new Date().toISOString(),
        ranges: RangeSet.fromCidrs(cidrs).serialize(),
      };
    }),
  );
}

export class RelayDetector {
  private timer: ReturnType<typeof setInterval> | undefined;

  private constructor(
    private readonly loaded: LoadedSource[],
    private readonly own: RangeSet,
    private readonly sources: RangeSource[],
    private readonly onRefreshError: (error: Error, source: string) => void,
  ) {}

  /**
   * Loads every source before resolving, so the detector never answers from
   * an empty list. Rejects if any source fails on this first load.
   */
  static async create(options: DetectorOptions = {}): Promise<RelayDetector> {
    const sources = options.sources ?? [appleEgressSource()];
    const loaded = (await loadSources(sources)).map(toLoaded);
    const detector = new RelayDetector(
      loaded,
      RangeSet.fromCidrs(options.ownNetworks ?? []),
      sources,
      options.onRefreshError ?? ((error, source) => console.error(`relay-detect: refreshing ${source} failed`, error)),
    );
    const interval = options.refreshIntervalMs ?? DAY_MS;
    if (interval > 0) {
      detector.timer = setInterval(() => void detector.refresh(), interval);
      // Don't hold a Bun or Node process open just for this.
      (detector.timer as { unref?: () => void }).unref?.();
    }
    return detector;
  }

  /** Builds a detector from lists loaded elsewhere (see loadSources). No timer. */
  static fromSerialized(data: SerializedSource[], options: Pick<DetectorOptions, 'ownNetworks'> = {}): RelayDetector {
    return new RelayDetector(data.map(toLoaded), RangeSet.fromCidrs(options.ownNetworks ?? []), [], () => {});
  }

  /**
   * Reloads every source. A source that fails keeps its previous list and
   * records the error in status(); the failure is also reported to
   * onRefreshError.
   */
  async refresh(): Promise<void> {
    await Promise.all(
      this.sources.map(async source => {
        const entry = this.loaded.find(l => l.source.name === source.name);
        if (!entry) throw new Error(`relay-detect: ${source.name} was never loaded`);
        try {
          entry.set = RangeSet.fromCidrs(await source.load());
          entry.loadedAt = new Date().toISOString();
          delete entry.lastError;
        } catch (error) {
          entry.lastError = (error as Error).message;
          this.onRefreshError(error as Error, source.name);
        }
      }),
    );
  }

  /** Own networks win over relay lists. Anything that isn't an IP is "unknown". */
  classify(ip: string): Classification {
    if (parseIp(ip) === null) return { kind: 'unknown' };
    if (this.own.has(ip)) return { kind: 'own-network', source: 'own-network' };
    for (const { source, set } of this.loaded) {
      if (set.has(ip)) return { kind: source.kind, source: source.name };
    }
    return { kind: 'unknown' };
  }

  status(): SourceStatus[] {
    return this.loaded.map(({ source, set, loadedAt, lastError }) => ({
      name: source.name,
      kind: source.kind,
      loadedAt,
      ranges: set.size,
      ...(lastError === undefined ? {} : { lastError }),
    }));
  }

  /** Stops the refresh timer. */
  stop(): void {
    clearInterval(this.timer);
    this.timer = undefined;
  }
}

function toLoaded(s: SerializedSource): LoadedSource {
  return { source: { name: s.name, kind: s.kind }, set: RangeSet.deserialize(s.ranges), loadedAt: s.loadedAt };
}
