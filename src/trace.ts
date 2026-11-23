// Cloudflare answers /cdn-cgi/trace on every site it proxies, with plain-text
// key=value lines that include the client's IP and whether it is using
// Cloudflare WARP. This is the only exact WARP signal: WARP has no published
// address list.

export interface CloudflareTrace {
  /** The client's IP as Cloudflare saw it. */
  ip: string;
  /** "off", "on", or "plus" (WARP+). */
  warp: string;
  /** "off" or "on": Cloudflare Zero Trust Gateway. */
  gateway: string;
  /** The Cloudflare data center, e.g. "SJC". */
  colo: string;
  /** The client's country, e.g. "US". */
  loc: string;
  /** Every field, as sent. */
  fields: Record<string, string>;
}

export function parseCloudflareTrace(text: string): CloudflareTrace | null {
  const fields: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const eq = line.indexOf('=');
    if (eq > 0) fields[line.slice(0, eq)] = line.slice(eq + 1);
  }
  // Without these two it isn't a Cloudflare trace, e.g. an origin's own 404 page.
  if (fields.ip === undefined || fields.warp === undefined) return null;
  return {
    ip: fields.ip,
    warp: fields.warp,
    gateway: fields.gateway ?? 'off',
    colo: fields.colo ?? '',
    loc: fields.loc ?? '',
    fields,
  };
}

/** True for WARP and WARP+. */
export function isWarp(trace: CloudflareTrace): boolean {
  return trace.warp !== 'off';
}

/**
 * Fetches the trace for the current site. Resolves to null when the request
 * didn't pass through Cloudflare (the origin answered instead), which on a
 * split-horizon site means the client reached it directly. Rejects on a
 * network failure.
 */
export async function fetchCloudflareTrace(
  url = '/cdn-cgi/trace',
  init: RequestInit = { cache: 'no-store' },
): Promise<CloudflareTrace | null> {
  const res = await fetch(url, init);
  if (!res.ok) return null;
  return parseCloudflareTrace(await res.text());
}
