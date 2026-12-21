import { EventEmitter } from 'node:events';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { UnauthorizedException } from '@nestjs/common';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { EventsController } from './events.controller.js';
import type { EventsService } from './events.service.js';
import { StreamSlots } from './stream-slots.js';
import type { JwtService } from '@nestjs/jwt';

describe('EventsController.stream — TOTP enforcement', () => {
  let controller: EventsController;
  let eventsService: {
    isAvailable: ReturnType<typeof vi.fn>;
    subscribeUserActivity: ReturnType<typeof vi.fn>;
  };
  let jwtService: { verifyAsync: ReturnType<typeof vi.fn> };

  const reqWith = (token?: string) =>
    ({
      headers: token ? { authorization: `Bearer ${token}` } : {},
      raw: { on: vi.fn() },
    }) as unknown as FastifyRequest;
  const makeReply = () =>
    ({ status: vi.fn().mockReturnThis(), send: vi.fn() }) as unknown as FastifyReply;

  beforeEach(() => {
    eventsService = { isAvailable: vi.fn().mockReturnValue(false), subscribeUserActivity: vi.fn() };
    jwtService = { verifyAsync: vi.fn() };
    controller = new EventsController(
      eventsService as unknown as EventsService,
      jwtService as unknown as JwtService,
    );
  });

  it('rejects a pre-TOTP partial token', async () => {
    jwtService.verifyAsync.mockResolvedValue({ sub: 'u1', totpEnabled: true, totpVerified: false });
    await expect(controller.stream(reqWith('partial-token'), makeReply())).rejects.toThrow(
      UnauthorizedException,
    );
    expect(eventsService.isAvailable).not.toHaveBeenCalled();
  });

  it('allows a fully verified token (proceeds past the TOTP check)', async () => {
    jwtService.verifyAsync.mockResolvedValue({ sub: 'u1', totpEnabled: true, totpVerified: true });
    const reply = makeReply();
    await controller.stream(reqWith('full-token'), reply);
    // Redis disabled in this test → it gets past the TOTP gate and returns the 503 notice.
    expect(eventsService.isAvailable).toHaveBeenCalled();
    expect(reply.status).toHaveBeenCalledWith(503);
  });

  it('allows an account without TOTP enabled', async () => {
    jwtService.verifyAsync.mockResolvedValue({ sub: 'u1', totpEnabled: false, totpVerified: true });
    const reply = makeReply();
    await controller.stream(reqWith('full-token'), reply);
    expect(reply.status).toHaveBeenCalledWith(503);
  });

  it('verifies the token with the one algorithm access tokens are signed with', async () => {
    jwtService.verifyAsync.mockResolvedValue({ sub: 'u1' });
    await controller.stream(reqWith('full-token'), makeReply());
    expect(jwtService.verifyAsync).toHaveBeenCalledWith('full-token', { algorithms: ['HS256'] });
  });
});

describe('EventsController.stream — open stream cap', () => {
  let controller: EventsController;
  let slots: StreamSlots;
  let eventsService: {
    isAvailable: ReturnType<typeof vi.fn>;
    subscribeUserActivity: ReturnType<typeof vi.fn>;
  };
  let jwtService: { verifyAsync: ReturnType<typeof vi.fn> };

  type RawReply = EventEmitter & {
    writeHead: ReturnType<typeof vi.fn>;
    write: ReturnType<typeof vi.fn>;
    destroyed: boolean;
    socket: { destroyed: boolean };
  };
  type Reply = {
    status: ReturnType<typeof vi.fn>;
    send: ReturnType<typeof vi.fn>;
    header: ReturnType<typeof vi.fn>;
    raw: RawReply;
  };

  const makeReply = (): Reply => ({
    status: vi.fn().mockReturnThis(),
    send: vi.fn(),
    header: vi.fn().mockReturnThis(),
    raw: Object.assign(new EventEmitter(), {
      writeHead: vi.fn(),
      write: vi.fn(),
      destroyed: false,
      socket: { destroyed: false },
    }),
  });
  const open = async (sub: string) => {
    jwtService.verifyAsync.mockResolvedValue({ sub });
    const reply = makeReply();
    const req = { headers: { authorization: 'Bearer t' }, raw: new EventEmitter() };
    await controller.stream(req as unknown as FastifyRequest, reply as unknown as FastifyReply);
    return reply;
  };
  const streaming = (r: Reply) => r.raw.writeHead.mock.calls.length === 1;

  beforeEach(() => {
    eventsService = {
      isAvailable: vi.fn().mockReturnValue(true),
      subscribeUserActivity: vi.fn(async () => vi.fn()),
    };
    jwtService = { verifyAsync: vi.fn() };
    controller = new EventsController(
      eventsService as unknown as EventsService,
      jwtService as unknown as JwtService,
    );
    slots = new StreamSlots(2, 3);
    (controller as unknown as { slots: StreamSlots }).slots = slots;
  });

  it('answers 429 once an account has its streams open, and frees a slot on close', async () => {
    const first = await open('u1');
    expect(streaming(first) && streaming(await open('u1'))).toBe(true);
    const refused = await open('u1');
    expect(streaming(refused)).toBe(false);
    expect(refused.status).toHaveBeenCalledWith(429);
    expect(refused.header).toHaveBeenCalledWith('Retry-After', '30');
    expect(eventsService.subscribeUserActivity).toHaveBeenCalledTimes(2);

    const unsubscribe = (await eventsService.subscribeUserActivity.mock.results[0]!
      .value) as ReturnType<typeof vi.fn>;
    first.raw.emit('close');
    first.raw.emit('close');
    await vi.waitFor(() => expect(slots.openFor('u1')).toBe(1));
    expect(unsubscribe).toHaveBeenCalledTimes(1);
    expect(streaming(await open('u1'))).toBe(true);
  });

  it('answers 503 when every stream is taken', async () => {
    await open('u1');
    await open('u1');
    await open('u2');
    const refused = await open('u3');
    expect(refused.status).toHaveBeenCalledWith(503);
    expect(streaming(refused)).toBe(false);
    expect(slots.open).toBe(3);
  });

  it('gives the slot back when the subscription cannot be made', async () => {
    const { promise, resolve } = Promise.withResolvers<null>();
    eventsService.subscribeUserActivity.mockReturnValue(promise);
    jwtService.verifyAsync.mockResolvedValue({ sub: 'u1' });
    const reply = makeReply();
    const req = { headers: { authorization: 'Bearer t' }, raw: new EventEmitter() };
    const pending = controller.stream(
      req as unknown as FastifyRequest,
      reply as unknown as FastifyReply,
    );
    await vi.waitFor(() => expect(eventsService.subscribeUserActivity).toHaveBeenCalledTimes(1));
    expect(slots.open).toBe(1);
    expect(reply.raw.writeHead).not.toHaveBeenCalled();
    expect(reply.raw.write).not.toHaveBeenCalled();

    resolve(null);
    await pending;
    expect(reply.status).toHaveBeenCalledWith(503);
    expect(reply.send).toHaveBeenCalledOnce();
    expect(reply.raw.writeHead).not.toHaveBeenCalled();
    expect(slots.open).toBe(0);
  });

  it('frees the slot at once when the client left before the stream started', async () => {
    jwtService.verifyAsync.mockResolvedValue({ sub: 'u1' });
    const reply = makeReply();
    reply.raw.destroyed = true;
    const req = { headers: { authorization: 'Bearer t' }, raw: new EventEmitter() };
    await controller.stream(req as unknown as FastifyRequest, reply as unknown as FastifyReply);
    expect(eventsService.subscribeUserActivity).not.toHaveBeenCalled();
    expect(slots.open).toBe(0);
    expect(streaming(reply)).toBe(false);
  });

  it('cancels a SUBSCRIBE in flight when the client leaves, and holds the slot until it is closed', async () => {
    const setup = Promise.withResolvers<(() => Promise<void>) | null>();
    eventsService.subscribeUserActivity.mockReturnValue(setup.promise);
    jwtService.verifyAsync.mockResolvedValue({ sub: 'u1' });
    const reply = makeReply();
    const req = { headers: { authorization: 'Bearer t' }, raw: new EventEmitter() };
    const pending = controller.stream(
      req as unknown as FastifyRequest,
      reply as unknown as FastifyReply,
    );
    await vi.waitFor(() => expect(eventsService.subscribeUserActivity).toHaveBeenCalledTimes(1));
    const signal = eventsService.subscribeUserActivity.mock.calls[0]![2] as AbortSignal;
    expect(signal.aborted).toBe(false);

    reply.raw.emit('close');
    expect(signal.aborted).toBe(true);
    expect(slots.open).toBe(1);

    // The subscriber still had to be closed (here it won the race against the cancel).
    const closed = Promise.withResolvers<void>();
    const close = vi.fn(() => closed.promise);
    setup.resolve(close);
    await pending;
    expect(reply.raw.writeHead).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(close).toHaveBeenCalledOnce());
    expect(slots.open).toBe(1);
    closed.resolve();
    await vi.waitFor(() => expect(slots.open).toBe(0));
  });
});
