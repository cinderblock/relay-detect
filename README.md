# relay-detect

Tell when a client reaches you through **iCloud Private Relay**, **Cloudflare WARP**, or your own network's
public IP.

It's built for one question: _"this person should be on my site's network, so why does the request look like it
came from the internet?"_ Private Relay and WARP both hide the local network, and a phone with custom DNS can
bypass split-horizon DNS and come in through your public IP. Each one has a different fix, so it pays to say
which one it is.

- **iCloud Private Relay**: exact. The client IP is checked against
  [Apple's published egress list](https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay/)
  (`mask-api.icloud.com/egress-ip-ranges.csv`, about 285,000 rows, refreshed daily).
- **Cloudflare WARP**: exact, but only on a site that Cloudflare proxies. WARP has no published address list.
  Cloudflare's `/cdn-cgi/trace` reports `warp=on` for the client, so the browser asks it.
- **Your own network**: exact. Pass your public CIDRs as `ownNetworks`.

## Server: a long-running process (Bun, Node)

```ts
import { RelayDetector } from 'relay-detect';

const detector = await RelayDetector.create({ ownNetworks: ['203.0.113.7/32'] });

detector.classify('172.224.226.9'); // { kind: 'icloud-private-relay', source: 'apple-egress' }
detector.classify('203.0.113.7'); //   { kind: 'own-network', source: 'own-network' }
detector.classify('8.8.8.8'); //       { kind: 'unknown' }
```

`create()` loads every source before it resolves and rejects if one fails, so it never answers from an empty list.
After that it refreshes once a day (`refreshIntervalMs`). A failed refresh keeps the previous list, calls
`onRefreshError` (default `console.error`), and shows up in `detector.status()`.

## Server: no long-lived process (Cloudflare Workers)

Refresh on a schedule, store the result, and build a detector per request:

```ts
import { RelayDetector, appleEgressSource, loadSources } from 'relay-detect';

// Cron Trigger, daily:
await env.KV.put('relay-lists', JSON.stringify(await loadSources([appleEgressSource()])));

// Each request:
const detector = RelayDetector.fromSerialized(JSON.parse(await env.KV.get('relay-lists')), { ownNetworks });
detector.classify(request.headers.get('CF-Connecting-IP') ?? '');
```

## Browser: WARP

```ts
import { fetchCloudflareTrace, isWarp } from 'relay-detect/trace';

const trace = await fetchCloudflareTrace(); // null when the origin answered, not Cloudflare
if (trace && isWarp(trace)) showWarpWarning();
```

On a split-horizon site, `null` also tells you the client reached your origin directly.

## Sources

A `RangeSource` is anything that can produce a list of CIDRs for one kind of relay. `appleEgressSource()` is the
one built in. It refuses a download with fewer than 10,000 rows, which means a broken fetch, not a smaller
network.

Apple's list can lag new relay addresses. Treat a match as a confident answer and a miss as "probably not".

## Development

```sh
bun install
bun run check   # typecheck, prettier, tests
bun run build   # dist/ for Node consumers
```

## Releasing

Push a version tag that matches `package.json` (`git tag v0.1.0 && git push origin v0.1.0`).
`.github/workflows/release.yml` publishes the tarball CI built, with provenance, through npm trusted publishing. Never
publish from a workstation: `prepublishOnly` refuses outside CI.

## License

MIT
