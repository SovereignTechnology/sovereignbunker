import dns from 'node:dns';
import type { LookupFunction } from 'node:net';
import WebSocket from 'ws';

/**
 * SafeWebSocket — a `ws` subclass whose DNS resolution refuses private/reserved addresses.
 *
 * The string-level relay-URL validation (SafeRelayUrlSchema) blocks literal private IPs, but a
 * public hostname whose DNS answer is private/reserved sails through — and DNS can be rebound
 * between check and connect. Because the check here happens inside the socket's `lookup`, it runs
 * on EVERY connection attempt the pool makes (subscribe, publish, self-ping, watchdog reconnect),
 * closing the TOCTOU window entirely. Node's autoSelectFamily calls lookup with `all: true`, so
 * both shapes are handled.
 *
 * Set ALLOW_PRIVATE_RELAYS=true to opt out (e.g. a self-hosted relay on your LAN or tailnet).
 */

// Read per connection (not once at module load) so tests can toggle it at runtime.
const allowPrivate = () => {
  const v = process.env['ALLOW_PRIVATE_RELAYS'];
  return v === 'true' || v === '1' || v === 'yes';
};

function isPrivateIpv4(ip: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false; // not dotted quad; not our concern here
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  if (a === 0 || a === 10 || a === 127) return true; // "this network", private, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT (100.64.0.0/10, incl. tailnet)
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // home/office LAN
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved
  return false;
}

function isPrivateIpv6(ip: string): boolean {
  const norm = ip.toLowerCase();
  if (norm === '::' || norm === '::1') return true;
  if (norm.startsWith('fc') || norm.startsWith('fd')) return true; // fc00::/7 unique-local
  if (/^fe[89ab]/.test(norm)) return true; // fe80::/10 link-local
  if (/^ff/.test(norm)) return true; // ff00::/8 multicast
  // IPv4-mapped IPv6 in dotted form: ::ffff:1.2.3.4
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(norm);
  if (mapped) return isPrivateIpv4(mapped[1]!);
  // IPv4-mapped IPv6 in hex form: ::ffff:7f00:1
  const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(norm);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1]!, 16);
    const lo = parseInt(hexMapped[2]!, 16);
    return isPrivateIpv4(`${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`);
  }
  // 6to4 (2002::/16) embeds an IPv4 address — decode and check it.
  const sixToFour = /^2002:([0-9a-f]{1,4}):([0-9a-f]{1,4})/.exec(norm);
  if (sixToFour) {
    const hi = parseInt(sixToFour[1]!, 16);
    const lo = parseInt(sixToFour[2]!, 16);
    return isPrivateIpv4(`${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`);
  }
  if (norm.startsWith('2001:db8')) return true; // documentation range
  return false;
}

/** Exported for tests. True when the IP is private, reserved, or otherwise not public unicast. */
export function isPrivateOrReservedIp(ip: string): boolean {
  if (ip.includes(':')) return isPrivateIpv6(ip);
  return isPrivateIpv4(ip);
}

type AnyLookupCallback = (
  err: NodeJS.ErrnoException | null,
  address?: string | dns.LookupAddress[],
  family?: number,
) => void;

/**
 * dns.lookup replacement honoring both call shapes Node uses (single address, and
 * autoSelectFamily's `all: true`). Rejects the connection if ANY resolved address is
 * private/reserved — an attacker cannot smuggle a private answer in alongside a public one.
 */
export const safeLookup: LookupFunction = ((
  hostname: string,
  options: dns.LookupOptions,
  callback: AnyLookupCallback,
) => {
  dns.lookup(hostname, { ...options, all: true, verbatim: true }, (err, addresses) => {
    if (err) return callback(err);
    if (!addresses || addresses.length === 0) {
      return callback(new Error(`Refusing to resolve ${hostname}: no addresses`));
    }
    if (!allowPrivate()) {
      for (const addr of addresses) {
        if (isPrivateOrReservedIp(addr.address)) {
          return callback(
            new Error(
              `Refusing to connect to ${hostname}: resolves to private/reserved address ${addr.address}`,
            ),
          );
        }
      }
    }
    if (options.all) return callback(null, addresses);
    const first = addresses[0]!;
    return callback(null, first.address, first.family);
  });
}) as LookupFunction;

type SafeWebSocketOptions = ConstructorParameters<typeof WebSocket>[2] & {
  lookup?: LookupFunction;
};

/**
 * ws passes options straight to http.request, whose `lookup` reaches net/tls on every
 * (re)connect. Constructor mirrors ws: (address, protocols?, options?).
 */
export class SafeWebSocket extends WebSocket {
  constructor(
    address: string | URL,
    protocols?: string | string[] | SafeWebSocketOptions,
    options?: SafeWebSocketOptions,
  ) {
    if (protocols !== undefined && typeof protocols === 'object' && !Array.isArray(protocols)) {
      // Called as new SafeWebSocket(url, options)
      super(address, { ...(protocols as SafeWebSocketOptions), lookup: safeLookup });
    } else {
      // Called as new SafeWebSocket(url, [protocols], options)
      super(address, protocols as string | string[] | undefined, {
        ...(options ?? {}),
        lookup: safeLookup,
      });
    }
  }
}
