import { describe, expect, test } from 'bun:test';
import {
  RangeSet,
  RelayDetector,
  loadSources,
  parseAppleEgressCsv,
  parseCidr,
  parseCloudflareTrace,
  parseIp,
  isWarp,
  type RangeSource,
} from '../src/index.ts';

describe('parseIp', () => {
  test('IPv4', () => {
    expect(parseIp('1.2.3.4')).toEqual({ version: 4, value: 0x01020304 });
    expect(parseIp('255.255.255.255')).toEqual({ version: 4, value: 0xffffffff });
    expect(parseIp('256.1.1.1')).toBeNull();
    expect(parseIp('1.2.3')).toBeNull();
    expect(parseIp('01.2.3.4a')).toBeNull();
  });
  test('IPv6 forms', () => {
    expect(parseIp('::')).toEqual({ version: 6, value: 0n });
    expect(parseIp('::1')).toEqual({ version: 6, value: 1n });
    expect(parseIp('2001:db8::1')).toEqual({ version: 6, value: (0x20010db8n << 96n) | 1n });
    expect(parseIp('[2001:db8::1]')).toEqual(parseIp('2001:db8::1'));
    expect(parseIp('fe80::1%en0')).toEqual({ version: 6, value: (0xfe80n << 112n) | 1n });
    expect(parseIp('1:2:3:4:5:6:7:8')).toEqual({
      version: 6,
      value: 0x0001000200030004000500060007_0008n,
    });
    expect(parseIp('64:ff9b::1.2.3.4')).toEqual({ version: 6, value: (0x64ff9bn << 96n) | 0x01020304n });
  });
  test('IPv4-mapped IPv6 is IPv4', () => {
    expect(parseIp('::ffff:1.2.3.4')).toEqual({ version: 4, value: 0x01020304 });
    expect(parseIp('::ffff:102:304')).toEqual({ version: 4, value: 0x01020304 });
  });
  test('bad IPv6', () => {
    for (const bad of ['1::2::3', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7::8', '12345::', 'g::1', '1.2.3.4::', ':']) {
      expect(parseIp(bad)).toBeNull();
    }
  });
});

describe('parseCidr', () => {
  test('masks host bits', () => {
    expect(parseCidr('10.1.2.3/8')).toEqual({ version: 4, start: 0x0a000000, end: 0x0affffff });
    expect(parseCidr('0.0.0.0/0')).toEqual({ version: 4, start: 0, end: 0xffffffff });
    expect(parseCidr('1.2.3.4')).toEqual({ version: 4, start: 0x01020304, end: 0x01020304 });
    const v6 = parseCidr('2a02:26f7:b3c0:4000::/64');
    expect(v6.start).toBe(0x2a0226f7b3c04000n << 64n);
    expect(v6.end).toBe((0x2a0226f7b3c04000n << 64n) | 0xffffffffffffffffn);
  });
  test('rejects', () => {
    for (const bad of ['1.2.3.4/33', '::/129', '1.2.3.4/', '1.2.3.4/x', 'nope/8', '1.2.3.4/8/8']) {
      expect(() => parseCidr(bad)).toThrow();
    }
  });
});

describe('RangeSet', () => {
  const set = RangeSet.fromCidrs(['10.0.0.0/24', '10.0.1.0/24', '10.0.3.0/24', '2001:db8::/32', '2001:db9::/32']);
  test('merges adjacent and keeps gaps', () => {
    expect(set.size).toEqual({ v4: 2, v6: 1 });
    expect(set.has('10.0.1.255')).toBe(true);
    expect(set.has('10.0.2.0')).toBe(false);
    expect(set.has('10.0.3.7')).toBe(true);
    expect(set.has('2001:db9:ffff::1')).toBe(true);
    expect(set.has('2001:dba::')).toBe(false);
    expect(set.has('not an ip')).toBe(false);
  });
  test('round-trips through serialize', () => {
    const copy = RangeSet.deserialize(JSON.parse(JSON.stringify(set.serialize())));
    for (const ip of ['10.0.0.5', '10.0.2.0', '2001:db8::1', '2001:dba::']) expect(copy.has(ip)).toBe(set.has(ip));
  });
});

describe('Apple CSV', () => {
  test('takes the first column', () => {
    expect(parseAppleEgressCsv('172.224.226.0/27,GB,GB-EN,London,\r\n2a02:26f7::/64,US,US-CA,,\n\n')).toEqual([
      '172.224.226.0/27',
      '2a02:26f7::/64',
    ]);
  });
  test('throws on a row without a CIDR', () => {
    expect(() => parseAppleEgressCsv('<html>oops</html>')).toThrow(/line 1/);
  });
});

function fakeSource(lists: string[][]): RangeSource & { calls: number } {
  const source = {
    name: 'fake',
    kind: 'icloud-private-relay' as const,
    calls: 0,
    async load() {
      const list = lists[source.calls++];
      if (!list) throw new Error('boom');
      return list;
    },
  };
  return source;
}

describe('RelayDetector', () => {
  test('classifies relay, own network, and unknown', async () => {
    const detector = await RelayDetector.create({
      sources: [fakeSource([['172.224.226.0/27', '2a02:26f7::/32']])],
      ownNetworks: ['203.0.113.7/32'],
      refreshIntervalMs: 0,
    });
    expect(detector.classify('172.224.226.9')).toEqual({ kind: 'icloud-private-relay', source: 'fake' });
    expect(detector.classify('::ffff:172.224.226.9').kind).toBe('icloud-private-relay');
    expect(detector.classify('2a02:26f7:1::1').kind).toBe('icloud-private-relay');
    expect(detector.classify('203.0.113.7')).toEqual({ kind: 'own-network', source: 'own-network' });
    expect(detector.classify('8.8.8.8')).toEqual({ kind: 'unknown' });
    expect(detector.classify('garbage')).toEqual({ kind: 'unknown' });
  });

  test('first load failure rejects', async () => {
    expect(RelayDetector.create({ sources: [fakeSource([])], refreshIntervalMs: 0 })).rejects.toThrow(/fake/);
  });

  test('failed refresh keeps the old list and reports it', async () => {
    const errors: string[] = [];
    const source = fakeSource([['1.1.1.0/24']]);
    const detector = await RelayDetector.create({
      sources: [source],
      refreshIntervalMs: 0,
      onRefreshError: (e, name) => errors.push(`${name}: ${e.message}`),
    });
    await detector.refresh();
    expect(detector.classify('1.1.1.1').kind).toBe('icloud-private-relay');
    expect(errors).toEqual(['fake: boom']);
    expect(detector.status()[0]?.lastError).toBe('boom');
  });

  test('successful refresh swaps the list', async () => {
    const detector = await RelayDetector.create({
      sources: [fakeSource([['1.1.1.0/24'], ['2.2.2.0/24']])],
      refreshIntervalMs: 0,
    });
    await detector.refresh();
    expect(detector.classify('1.1.1.1').kind).toBe('unknown');
    expect(detector.classify('2.2.2.2').kind).toBe('icloud-private-relay');
    expect(detector.status()[0]?.lastError).toBeUndefined();
  });

  test('fromSerialized matches the live detector', async () => {
    const data = await loadSources([fakeSource([['1.1.1.0/24']])]);
    const detector = RelayDetector.fromSerialized(JSON.parse(JSON.stringify(data)), { ownNetworks: ['9.9.9.9'] });
    expect(detector.classify('1.1.1.1').kind).toBe('icloud-private-relay');
    expect(detector.classify('9.9.9.9').kind).toBe('own-network');
  });
});

describe('Cloudflare trace', () => {
  const sample =
    'fl=1f1\nh=example.com\nip=203.0.113.7\nts=1.2\nvisit_scheme=https\ncolo=SJC\nloc=US\nwarp=off\ngateway=off\n';
  test('parses', () => {
    const trace = parseCloudflareTrace(sample)!;
    expect(trace.ip).toBe('203.0.113.7');
    expect(trace.colo).toBe('SJC');
    expect(isWarp(trace)).toBe(false);
    expect(isWarp(parseCloudflareTrace(sample.replace('warp=off', 'warp=plus'))!)).toBe(true);
  });
  test('an origin 404 page is not a trace', () => {
    expect(parseCloudflareTrace('<html>Not Found</html>')).toBeNull();
  });
});
