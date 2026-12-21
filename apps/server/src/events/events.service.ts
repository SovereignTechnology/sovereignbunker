import { Injectable, Logger, OnModuleDestroy } from '@nestjs/common';
import Redis from 'ioredis';

const CHANNEL_PREFIX = 'bunker46:user:';
/** Bounds the first SUBSCRIBE only. A resubscribe after a reconnect waits, as before. */
const SUBSCRIBE_TIMEOUT_MS = 5_000;
/** `disconnect()` ends the socket and forces it shut after ioredis' disconnectTimeout (2 s). */
const CLOSE_TIMEOUT_MS = 3_000;

/** Disconnects a subscriber and resolves once its connection has ended (bounded). Never rejects. */
async function closeSubscriber(subscriber: Redis): Promise<void> {
  if (subscriber.status === 'end') return;
  const ended = new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, CLOSE_TIMEOUT_MS);
    subscriber.once('end', () => {
      clearTimeout(timer);
      resolve();
    });
  });
  subscriber.disconnect();
  await ended;
}

@Injectable()
export class EventsService implements OnModuleDestroy {
  private readonly logger = new Logger(EventsService.name);
  private publisher: Redis | null = null;

  constructor() {
    const url = process.env['REDIS_URL'];
    if (url) {
      try {
        this.publisher = new Redis(url, { maxRetriesPerRequest: null });
        this.logger.log('Redis connected for events');
      } catch (err) {
        this.logger.warn(`Redis connection failed: ${err}`);
      }
    }
  }

  async onModuleDestroy() {
    if (this.publisher) {
      await this.publisher.quit();
    }
  }

  channelForUser(userId: string): string {
    return `${CHANNEL_PREFIX}${userId}:activity`;
  }

  async publishUserActivity(userId: string): Promise<void> {
    if (!this.publisher) return;
    try {
      const channel = this.channelForUser(userId);
      await this.publisher.publish(channel, JSON.stringify({ type: 'activity', ts: Date.now() }));
    } catch (err) {
      this.logger.warn(`Failed to publish activity: ${err}`);
    }
  }

  isAvailable(): boolean {
    return this.publisher != null;
  }

  /**
   * Subscribes to a user's activity channel. Resolves to a function that closes the subscriber and
   * resolves once its connection has ended, or to null when Redis is unavailable, the SUBSCRIBE
   * fails or times out, or `signal` aborts first (the subscriber is closed before null resolves).
   */
  async subscribeUserActivity(
    userId: string,
    onMessage: () => void,
    signal?: AbortSignal,
  ): Promise<(() => Promise<void>) | null> {
    if (!this.publisher || signal?.aborted) return null;
    // No commandTimeout on the duplicate: it would also arm the automatic resubscribe after a
    // reconnect, whose rejection nothing handles. Only this first SUBSCRIBE is bounded.
    const subscriber = this.publisher.duplicate();
    subscriber.on('message', onMessage);
    let rejectStop: (err: Error) => void = () => undefined;
    const stop = new Promise<never>((_, reject) => {
      rejectStop = reject;
    });
    const timer = setTimeout(
      () => rejectStop(new Error('Redis SUBSCRIBE timed out')),
      SUBSCRIBE_TIMEOUT_MS,
    );
    const onAbort = () => rejectStop(new Error('stream closed during SUBSCRIBE'));
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      // Promise.race handles the loser's later rejection, so none goes unhandled.
      await Promise.race([subscriber.subscribe(this.channelForUser(userId)), stop]);
    } catch (err) {
      if (!signal?.aborted) this.logger.warn(`Redis subscribe failed: ${err}`);
      await closeSubscriber(subscriber);
      return null;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    }
    return () => closeSubscriber(subscriber);
  }
}
