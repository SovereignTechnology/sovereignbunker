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
    vi.stubEnv('REDIS_URL', undefined);
    service = new EventsService();
  });

  afterEach(async () => {
    await service.onModuleDestroy();
    vi.unstubAllEnvs();
  });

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
    vi.stubEnv('REDIS_URL', 'redis://localhost');
    service = new EventsService();
    const { promise, reject } = Promise.withResolvers<number>();
    const subscriber = {
      on: vi.fn(),
      subscribe: vi.fn().mockReturnValue(promise),
      disconnect: vi.fn(),
    };
    duplicate.mockReturnValueOnce(subscriber);

    const subscribing = service.subscribeUserActivity('user-1', vi.fn());
    expect(subscriber.subscribe).toHaveBeenCalledWith('bunker46:user:user-1:activity');
    reject(new Error('Redis rejected SUBSCRIBE'));
    await expect(subscribing).resolves.toBeNull();
    expect(subscriber.disconnect).toHaveBeenCalledOnce();
  });
});
