import { EventEmitter } from 'node:events';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { EventsService } from './events.service.js';

const duplicate = vi.fn();
vi.mock('ioredis', () => ({
  default: class {
    duplicate = duplicate;
    quit = vi.fn().mockResolvedValue(undefined);
  },
}));

describe('EventsService', () => {
  let service: EventsService;

  beforeEach(() => {
    duplicate.mockReset();
    vi.stubEnv('REDIS_URL', undefined);
    service = new EventsService();
  });

  afterEach(async () => {
    await service.onModuleDestroy();
    vi.useRealTimers();
    vi.unstubAllEnvs();
  });

  /** A stand-in for an ioredis subscriber; `disconnect()` ends it unless `endsOnDisconnect` is false. */
  const fakeSubscriber = (subscribed: Promise<number>, endsOnDisconnect = true) => {
    const subscriber = Object.assign(new EventEmitter(), {
      status: 'ready',
      subscribe: vi.fn().mockReturnValue(subscribed),
      disconnect: vi.fn(() => {
        if (!endsOnDisconnect) return;
        subscriber.status = 'end';
        subscriber.emit('end');
      }),
    });
    duplicate.mockReturnValueOnce(subscriber);
    return subscriber;
  };
  const withRedis = () => {
    vi.stubEnv('REDIS_URL', 'redis://localhost');
    service = new EventsService();
  };

  it('should return channel name for user', () => {
    expect(service.channelForUser('user-1')).toBe('bunker46:user:user-1:activity');
  });

  it('should not be available when REDIS_URL is not set', () => {
    expect(service.isAvailable()).toBe(false);
  });

  it('should no-op publishUserActivity when Redis not available', async () => {
    await expect(service.publishUserActivity('user-1')).resolves.toBeUndefined();
  });

  it('should return null from subscribeUserActivity when Redis not available', async () => {
    await expect(service.subscribeUserActivity('user-1', () => {})).resolves.toBeNull();
  });

  it('reports a rejected Redis subscription and disconnects its client', async () => {
    withRedis();
    const { promise, reject } = Promise.withResolvers<number>();
    const subscriber = fakeSubscriber(promise);

    const subscribing = service.subscribeUserActivity('user-1', vi.fn());
    expect(subscriber.subscribe).toHaveBeenCalledWith('bunker46:user:user-1:activity');
    reject(new Error('Redis rejected SUBSCRIBE'));
    await expect(subscribing).resolves.toBeNull();
    expect(subscriber.disconnect).toHaveBeenCalledOnce();
  });

  it('bounds only the first SUBSCRIBE: no client-wide command timeout', async () => {
    vi.useFakeTimers();
    withRedis();
    const subscriber = fakeSubscriber(new Promise<number>(() => undefined));

    const subscribing = service.subscribeUserActivity('user-1', vi.fn());
    // A commandTimeout here would also arm ioredis' own resubscribe after a reconnect.
    expect(duplicate).toHaveBeenLastCalledWith();
    await vi.advanceTimersByTimeAsync(4_999);
    expect(subscriber.disconnect).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    await expect(subscribing).resolves.toBeNull();
    expect(subscriber.disconnect).toHaveBeenCalledOnce();
  });

  it('abandons a SUBSCRIBE in flight when the stream closes, after closing its client', async () => {
    withRedis();
    const subscriber = fakeSubscriber(new Promise<number>(() => undefined));
    const abort = new AbortController();

    const subscribing = service.subscribeUserActivity('user-1', vi.fn(), abort.signal);
    abort.abort();
    await expect(subscribing).resolves.toBeNull();
    expect(subscriber.disconnect).toHaveBeenCalledOnce();
    expect(subscriber.status).toBe('end');
  });

  it('does not open a subscriber for a stream that already closed', async () => {
    withRedis();
    const abort = new AbortController();
    abort.abort();
    await expect(
      service.subscribeUserActivity('user-1', vi.fn(), abort.signal),
    ).resolves.toBeNull();
    expect(duplicate).not.toHaveBeenCalled();
  });

  it('resolves its close only once the connection has ended', async () => {
    withRedis();
    const subscriber = fakeSubscriber(Promise.resolve(1), false);
    const close = await service.subscribeUserActivity('user-1', vi.fn());
    expect(close).toBeTypeOf('function');

    let closed = false;
    const closing = close!().then(() => {
      closed = true;
    });
    await Promise.resolve();
    expect(subscriber.disconnect).toHaveBeenCalledOnce();
    expect(closed).toBe(false);
    subscriber.emit('end');
    await closing;
    expect(closed).toBe(true);
  });

  it('stops waiting for the end of a connection after 3 s', async () => {
    vi.useFakeTimers();
    withRedis();
    fakeSubscriber(Promise.resolve(1), false);
    const close = await service.subscribeUserActivity('user-1', vi.fn());

    let closed = false;
    void close!().then(() => {
      closed = true;
    });
    await vi.advanceTimersByTimeAsync(2_999);
    expect(closed).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(closed).toBe(true);
  });
});
