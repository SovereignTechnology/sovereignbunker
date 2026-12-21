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
    if (reply.raw.destroyed || reply.raw.socket?.destroyed === true) {
      // Gone before anything was set up: no 'close' will come, and nothing needs closing.
      slot.release();
      return;
    }
    let streaming = false;
    const abort = new AbortController();
    const setup = this.eventsService.subscribeUserActivity(
      userId,
      () => {
        if (!streaming) return;
        try {
          (reply.raw as NodeJS.WritableStream).write('data: activity\n\n');
        } catch {
          // client may have disconnected
        }
      },
      abort.signal,
    );
    let finished = false;
    // The one way out once the slot is taken: stop delivery, cancel a SUBSCRIBE still in flight,
    // close the subscriber, and only then give the slot back, so the cap also bounds Redis
    // connections. Registered on the response before the SUBSCRIBE is awaited, so a client that
    // leaves during setup cancels it. (The response closes whenever the client goes away.)
    const finish = () => {
      if (finished) return;
      finished = true;
      streaming = false;
      abort.abort();
      void setup
        .then((close) => close?.())
        .catch(() => undefined)
        .finally(() => slot.release());
    };
    reply.raw.on('close', finish);
    const subscription = await setup;
    if (finished) return;
    if (!subscription) {
      // No subscriber was opened: nothing to close, so the slot goes back now.
      finished = true;
      slot.release();
      reply.status(503).send({ message: 'Events service unavailable' });
      return;
    }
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
