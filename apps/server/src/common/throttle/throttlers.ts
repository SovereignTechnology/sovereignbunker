import type { ExecutionContext } from '@nestjs/common';
import { Throttle, type ThrottlerOptions } from '@nestjs/throttler';

/**
 * Key under which @nestjs/throttler's `@Throttle` stores a route's limit, followed by the
 * throttler's name. The package does not export it; `throttlers.spec.ts` proves it still matches.
 */
export const THROTTLER_LIMIT_KEY = 'THROTTLER:LIMIT';

/** The strict throttler for routes that check a credential (password, TOTP code, passkey, token). */
export const AUTH_THROTTLER = 'auth';
export const AUTH_LIMIT = { limit: 10, ttl: 60_000 } as const;

/** Whether the route or its controller sets a limit for the named throttler with `@Throttle`. */
export function declaresThrottler(context: ExecutionContext, name: string): boolean {
  const key = THROTTLER_LIMIT_KEY + name;
  return [context.getHandler(), context.getClass()].some(
    (target) => Reflect.getMetadata(key, target) !== undefined,
  );
}

/**
 * The app's throttlers. With @nestjs/throttler v6 every named throttler applies to every route
 * unless the route opts out, so a global `auth` throttler would hold every API route to 10/min per
 * client and 429 the web UI in normal use (GitHub #16). `default` therefore stays global, and
 * `auth` runs only where a route or controller opts in with `@AuthThrottle()` (or sets an `auth`
 * limit with `@Throttle`): on the routes where a caller could guess a credential.
 */
export const THROTTLERS: ThrottlerOptions[] = [
  { name: 'default', ttl: 60_000, limit: 100 },
  {
    name: AUTH_THROTTLER,
    ...AUTH_LIMIT,
    skipIf: (context) => !declaresThrottler(context, AUTH_THROTTLER),
  },
];

/** Puts a credential-checking route (or a whole controller) under the strict `auth` throttler. */
export const AuthThrottle = (): MethodDecorator & ClassDecorator =>
  Throttle({ [AUTH_THROTTLER]: { ...AUTH_LIMIT } });
