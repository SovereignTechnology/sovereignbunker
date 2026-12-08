import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { isPrivateOrReservedIp, safeLookup } from './safe-websocket.js';

describe('isPrivateOrReservedIp', () => {
  const cases: Array<[string, boolean]> = [
    ['0.0.0.0', true],
    ['10.0.0.5', true],
    ['100.64.0.1', true],
    ['100.127.255.254', true],
    ['127.0.0.1', true],
    ['127.53.0.9', true],
    ['169.254.169.254', true],
    ['172.16.0.1', true],
    ['172.31.255.255', true],
    ['172.15.0.1', false],
    ['172.32.0.1', false],
    ['192.0.0.1', true],
    ['192.0.2.1', true],
    ['192.168.1.1', true],
    ['198.18.0.1', true],
    ['198.19.255.1', true],
    ['198.51.100.7', true],
    ['203.0.113.9', true],
    ['224.0.0.1', true],
    ['240.0.0.1', true],
    ['255.255.255.255', true],
    ['8.8.8.8', false],
    ['1.1.1.1', false],
    ['93.184.216.34', false],
    ['::', true],
    ['::1', true],
    ['fd00::1', true],
    ['fc12:3456::1', true],
    ['fe80::1', true],
    ['feab::1', true],
    ['ff02::1', true],
    ['::ffff:127.0.0.1', true],
    ['::ffff:10.1.2.3', true],
    ['::ffff:7f00:1', true], // ::ffff:127.0.0.1 in hex form
    ['::ffff:8.8.8.8', false],
    ['2002:c0a8:0101::1', true], // 6to4 embedding 192.168.1.1
    ['2002:0808:0808::1', false], // 6to4 embedding 8.8.8.8
    ['2001:4860:4860::8888', false],
    ['2606:4700:4700::1111', false],
  ];

  it.each(cases)('%s → %s', (ip, expected) => {
    expect(isPrivateOrReservedIp(ip)).toBe(expected);
  });
});

describe('safeLookup', () => {
  it('rejects an address that resolves to loopback', async () => {
    const err = await new Promise<Error | null>((resolve) => {
      safeLookup('127.0.0.1', {}, (e) => resolve(e as Error | null));
    });
    expect(err).toBeTruthy();
    expect(err!.message).toMatch(/private\/reserved/);
  });

  it('rejects localhost by resolution (not by string)', async () => {
    const err = await new Promise<Error | null>((resolve) => {
      safeLookup('localhost', {}, (e) => resolve(e as Error | null));
    });
    expect(err).toBeTruthy();
  });

  it('allows a public literal address', async () => {
    const result = await new Promise<{ err: Error | null; address?: string }>((resolve) => {
      safeLookup('1.1.1.1', {}, (err, address) =>
        resolve({
          err: err as Error | null,
          address: typeof address === 'string' ? address : undefined,
        }),
      );
    });
    expect(result.err).toBeNull();
    expect(result.address).toBe('1.1.1.1');
  });

  it('returns the full list when options.all is set', async () => {
    const result = await new Promise<{
      err: Error | null;
      addresses?: import('node:dns').LookupAddress[];
    }>((resolve) => {
      safeLookup('1.1.1.1', { all: true }, (err, addresses) =>
        resolve({
          err: err as Error | null,
          addresses: addresses as import('node:dns').LookupAddress[],
        }),
      );
    });
    expect(result.err).toBeNull();
    expect(result.addresses?.length).toBeGreaterThan(0);
  });
});

describe('safeLookup with ALLOW_PRIVATE_RELAYS', () => {
  beforeEach(() => {
    vi.resetModules();
    vi.stubEnv('ALLOW_PRIVATE_RELAYS', 'true');
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  it('permits private targets when explicitly opted in', async () => {
    const { safeLookup: relaxed } = await import('./safe-websocket.js');
    const result = await new Promise<{ err: Error | null; address?: string }>((resolve) => {
      relaxed('127.0.0.1', {}, (err, address) =>
        resolve({
          err: err as Error | null,
          address: typeof address === 'string' ? address : undefined,
        }),
      );
    });
    expect(result.err).toBeNull();
    expect(result.address).toBe('127.0.0.1');
  });
});
