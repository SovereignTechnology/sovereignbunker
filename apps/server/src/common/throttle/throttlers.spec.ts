import 'reflect-metadata';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { HttpStatus, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { Throttle, ThrottlerException, ThrottlerStorageService } from '@nestjs/throttler';
import { E2eThrottlerGuard } from '../guards/e2e-throttler.guard.js';
import { AUTH_LIMIT, AUTH_THROTTLER, THROTTLER_LIMIT_KEY, THROTTLERS } from './throttlers.js';
import { AuthController } from '../../auth/auth.controller.js';
import { UsersController } from '../../users/users.controller.js';
import { ConnectionsController } from '../../connections/connections.controller.js';
import { BunkerController } from '../../bunker/bunker.controller.js';
import { ApprovalsController } from '../../bunker/approvals.controller.js';
import { LoggingController } from '../../logging/logging.controller.js';
import { EventsController } from '../../events/events.controller.js';
import { KeyExportController } from '../../key-export/key-export.controller.js';

type Controller = abstract new (...args: never[]) => object;
type Req = { ip: string; headers: Record<string, string> };

const CONTROLLERS: Controller[] = [
  AuthController,
  UsersController,
  ConnectionsController,
  BunkerController,
  ApprovalsController,
  LoggingController,
  EventsController,
  KeyExportController,
];

/** Every route that checks a credential a caller could guess, and nothing else. */
const CREDENTIAL_ROUTES = [
  'AuthController.register',
  'AuthController.login',
  'AuthController.verifyTotp',
  'AuthController.setupTotp',
  'AuthController.enableTotp',
  'AuthController.disableTotp',
  'AuthController.refresh',
  'AuthController.passkeyRegisterVerify',
  'AuthController.passkeyLoginOptions',
  'AuthController.passkeyLoginVerify',
  'AuthController.deletePasskey',
  'UsersController.changePassword',
  'KeyExportController.exportKey',
].sort();

function handler(controller: Controller, name: string): (...args: unknown[]) => unknown {
  const fn = (controller.prototype as Record<string, unknown>)[name];
  if (typeof fn !== 'function') throw new Error(`${controller.name}.${name} is not a route`);
  return fn as (...args: unknown[]) => unknown;
}

/** `'Controller.route'` to the controller class and route name. */
function toRoute(route: string): [Controller, string] {
  const [controllerName, name] = route.split('.') as [string, string];
  const controller = CONTROLLERS.find((c) => c.name === controllerName);
  if (!controller) throw new Error(`unknown controller ${controllerName}`);
  return [controller, name];
}

function context(controller: Controller, name: string, req: Req): ExecutionContext {
  const res = { header: () => res };
  return {
    getClass: () => controller,
    getHandler: () => handler(controller, name),
    getType: () => 'http',
    switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }),
  } as unknown as ExecutionContext;
}

/** A logged-in browser behind a proxy that forwards its address (TRUST_PROXY set). */
const client = (ip: string): Req => ({
  ip,
  headers: { authorization: 'Bearer access.token.here', 'user-agent': 'vitest' },
});

describe('throttlers (NODE_ENV=production)', () => {
  const ORIGINAL_NODE_ENV = process.env['NODE_ENV'];
  let storage: ThrottlerStorageService;
  let guard: E2eThrottlerGuard;

  /** Resolves to the HTTP status the guard gives the request: 200 when it passes. */
  async function hit(controller: Controller, name: string, req: Req): Promise<number> {
    try {
      return (await guard.canActivate(context(controller, name, req))) ? HttpStatus.OK : 0;
    } catch (err) {
      if (err instanceof ThrottlerException) return err.getStatus();
      throw err;
    }
  }

  async function hits(controller: Controller, name: string, req: Req, n: number) {
    const out: number[] = [];
    for (let i = 0; i < n; i++) out.push(await hit(controller, name, req));
    return out;
  }

  beforeEach(async () => {
    process.env['NODE_ENV'] = 'production';
    storage = new ThrottlerStorageService();
    guard = new E2eThrottlerGuard(THROTTLERS, storage, new Reflector());
    await guard.onModuleInit();
  });

  afterEach(() => {
    storage.onApplicationShutdown();
    process.env['NODE_ENV'] = ORIGINAL_NODE_ENV;
  });

  it('puts exactly the credential-checking routes under the auth throttler', () => {
    const declared: string[] = [];
    for (const controller of CONTROLLERS) {
      if (Reflect.getMetadata(THROTTLER_LIMIT_KEY + AUTH_THROTTLER, controller) !== undefined) {
        declared.push(`${controller.name} (whole controller)`);
      }
      for (const name of Object.getOwnPropertyNames(controller.prototype)) {
        if (name === 'constructor') continue;
        const fn = (controller.prototype as Record<string, unknown>)[name];
        if (typeof fn !== 'function') continue;
        if (Reflect.getMetadata(THROTTLER_LIMIT_KEY + AUTH_THROTTLER, fn) !== undefined) {
          declared.push(`${controller.name}.${name}`);
        }
      }
    }
    expect(declared.sort()).toEqual(CREDENTIAL_ROUTES);
  });

  it('matches the key @nestjs/throttler stores route limits under', () => {
    // Applied by hand: spec files sit outside tsconfig, so decorator syntax is not compiled here.
    const route = () => undefined;
    Throttle({ [AUTH_THROTTLER]: { limit: 3, ttl: 1_000 } })({}, 'route', { value: route });
    expect(Reflect.getMetadata(THROTTLER_LIMIT_KEY + AUTH_THROTTLER, route)).toBe(3);
  });

  it.each([
    'UsersController.getProfile',
    'UsersController.getSettings',
    'ConnectionsController.list',
    'ConnectionsController.get',
    'LoggingController.getDashboardStats',
    'LoggingController.getDashboardActivity',
    'BunkerController.getStatus',
    'BunkerController.getRelays',
    'AuthController.listSessions',
    'AuthController.getAuthConfig',
  ])('lets one client make 30 authenticated %s calls in a minute', async (route) => {
    const [controller, name] = toRoute(route);
    const statuses = await hits(controller, name, client('203.0.113.7'), 30);
    expect(statuses).toEqual(Array(30).fill(HttpStatus.OK));
  });

  it('still holds ordinary routes to the default limit of 100 a minute per client', async () => {
    const statuses = await hits(ConnectionsController, 'list', client('203.0.113.7'), 101);
    expect(statuses.slice(0, 100)).toEqual(Array(100).fill(HttpStatus.OK));
    expect(statuses[100]).toBe(HttpStatus.TOO_MANY_REQUESTS);
  });

  it.each(CREDENTIAL_ROUTES)(
    'refuses the 11th %s attempt in a minute from one client with 429',
    async (route) => {
      const [controller, name] = toRoute(route);
      const statuses = await hits(controller, name, client('203.0.113.7'), AUTH_LIMIT.limit + 1);
      expect(statuses.slice(0, AUTH_LIMIT.limit)).toEqual(
        Array(AUTH_LIMIT.limit).fill(HttpStatus.OK),
      );
      expect(statuses[AUTH_LIMIT.limit]).toBe(HttpStatus.TOO_MANY_REQUESTS);
    },
  );

  it('counts failed TOTP attempts per client: another address still gets its own 10', async () => {
    await hits(AuthController, 'verifyTotp', client('203.0.113.7'), AUTH_LIMIT.limit);
    expect(await hit(AuthController, 'verifyTotp', client('203.0.113.7'))).toBe(
      HttpStatus.TOO_MANY_REQUESTS,
    );
    expect(await hit(AuthController, 'verifyTotp', client('198.51.100.9'))).toBe(HttpStatus.OK);
  });

  it('skips nothing in production: not localhost, not a bearer token', async () => {
    const local = client('127.0.0.1');
    const statuses = await hits(AuthController, 'login', local, AUTH_LIMIT.limit + 1);
    expect(statuses[AUTH_LIMIT.limit]).toBe(HttpStatus.TOO_MANY_REQUESTS);
  });
});
