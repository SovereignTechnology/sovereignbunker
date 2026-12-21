import { Controller, Get, Req, Res, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { EventsService } from './events.service.js';
import { StreamSlots } from './stream-slots.js';

/** The access token's algorithm, as JwtModule signs it (string secret) and JwtStrategy accepts it. */
const ACCESS_TOKEN_ALGORITHMS = ['HS256' as const];
const RETRY_AFTER_SECONDS = '30';

@Controller('api/events')
export class EventsController {
  /** One per process: the controller is a singleton. */
  readonly slots = new StreamSlots();

  constructor(
    private readonly eventsService: EventsService,
    private readonly jwtService: JwtService,
  ) {}

  @Get('stream')
  async stream(
    @Req() req: FastifyRequest,
    @Res({ passthrough: false }) reply: FastifyReply,
  ): Promise<void> {
    // Bearer header only — never a query parameter, so the token cannot land in access logs.
    const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
    if (!token) {
      throw new UnauthorizedException('Missing access token');
    }
    let payload: { sub: string; totpEnabled?: boolean; totpVerified?: boolean };
    try {
      payload = (await this.jwtService.verifyAsync(token, {
        algorithms: ACCESS_TOKEN_ALGORITHMS,
      })) as {
        sub: string;
        totpEnabled?: boolean;
        totpVerified?: boolean;
      };
    } catch {
      throw new UnauthorizedException('Invalid or expired token');
    }
    // Reject pre-TOTP partial tokens, mirroring TotpVerifiedGuard on the rest of the API.
    if (payload.totpEnabled === true && payload.totpVerified === false) {
      throw new UnauthorizedException('TOTP verification required');
    }
    const userId = payload.sub;
    if (!this.eventsService.isAvailable()) {
      reply.status(503).send({
        message: 'Real-time updates disabled (Redis not configured). Poll the API for updates.',
      });
      return;
    }
    const slot = this.slots.tryAcquire(userId);
    if (!slot.ok) {
      reply.header('Retry-After', RETRY_AFTER_SECONDS);
      if (slot.reason === 'user') {
        reply.status(429).send({ message: 'Too many open event streams for this account' });
      } else {
        reply.status(503).send({ message: 'Too many open event streams, try again later' });
      }
      return;
    }
    let streaming = false;
    const subscription = await this.eventsService.subscribeUserActivity(userId, () => {
      if (!streaming) return;
      try {
        (reply.raw as NodeJS.WritableStream).write('data: activity\n\n');
      } catch {
        // client may have disconnected
      }
    });
    if (reply.raw.destroyed || reply.raw.socket?.destroyed === true) {
      subscription?.();
      slot.release();
      return;
    }
    if (!subscription) {
      slot.release();
      reply.status(503).send({ message: 'Events service unavailable' });
      return;
    }
    let subscribed = true;
    const unsubscribe = () => {
      if (!subscribed) return;
      subscribed = false;
      subscription();
    };
    // The response closes when the client goes away: that frees the slot. The request's own
    // 'close' keeps ending the Redis subscription as before.
    const done = () => {
      unsubscribe();
      slot.release();
    };
    req.raw.on('close', unsubscribe);
    reply.raw.on('close', done);
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    (reply.raw as NodeJS.WritableStream).write('data: connected\n\n');
    streaming = true;
  }
}
