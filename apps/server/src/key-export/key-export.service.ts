import {
  BadRequestException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  InternalServerErrorException,
  Logger,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { getPublicKey } from 'nostr-tools/pure';
import * as nip19 from 'nostr-tools/nip19';
import * as nip49 from 'nostr-tools/nip49';
import { hexToBytes } from '@noble/hashes/utils.js';
import type { KeyExportDto, KeyExportRequest, KeyExportStatusDto } from '@bunker46/shared-types';
import { KEY_EXPORT_ENABLED_INJECTION_TOKEN } from '@bunker46/config';
import { PrismaService } from '../prisma/prisma.service.js';
import { UsersService } from '../users/users.service.js';
import { TotpService } from '../auth/totp.service.js';
import { EventsService } from '../events/events.service.js';
import { EncryptionService } from '../common/crypto/encryption.service.js';

/** Per account: failed tries in a row, and exports in all, before the rest of the window is refused. */
export const MAX_FAILED_TRIES = 5;
export const MAX_EXPORTS = 20;
export const TRIES_WINDOW_MS = 15 * 60_000;
/** Longer than an authenticator code can be valid, clock drift included. */
const USED_CODE_MS = 5 * 60_000;

/** As NIP-49 reads a password: two that look different may be the same to it. */
const samePassword = (a: string, b: string) => a.normalize('NFKC') === b.normalize('NFKC');

/** One text for a wrong password and a wrong, used or missing code: it does not say which. */
const WRONG_PROOF = 'Password or code is wrong';

/**
 * Hands the owner their own key, on a server whose operator allowed it (ALLOW_KEY_EXPORT). Everything
 * else in this app keeps keys inside, so a stolen session can use them only until it is found; this is
 * the one way out. It therefore asks for the password and the second factor every time, and leaves a
 * record before the key does. The key is never logged, stored or kept.
 */
@Injectable()
export class KeyExportService {
  private readonly logger = new Logger(KeyExportService.name);
  private readonly tries = new Map<string, { failed: number; all: number; until: number }>();
  /**
   * The last code each account used here, so that one code is good for one export. One is enough only
   * while verifyToken takes the current code alone: with a tolerance for older ones, keep them all.
   */
  private readonly usedCodes = new Map<string, { code: string; until: number }>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly usersService: UsersService,
    private readonly totpService: TotpService,
    private readonly encryption: EncryptionService,
    private readonly eventsService: EventsService,
    @Inject(KEY_EXPORT_ENABLED_INJECTION_TOKEN) private readonly enabled: boolean,
  ) {}

  async status(userId: string): Promise<KeyExportStatusDto> {
    const user = await this.usersService.findById(userId);
    return { enabled: this.enabled, needsCode: user.totpEnabled };
  }

  /** Refuses unless the operator allowed exports. Asked before anything in the request is read. */
  assertEnabled(): void {
    if (!this.enabled) throw new ForbiddenException('Key export is turned off on this server');
  }

  async exportKey(userId: string, keyId: string, request: KeyExportRequest): Promise<KeyExportDto> {
    this.assertEnabled();
    const start = Date.now();
    // Scoped by the owner, so a key of someone else and one that does not exist look the same.
    const key = await this.prisma.nsecKey.findFirst({ where: { id: keyId, userId } });
    if (!key) throw new NotFoundException('Key not found');

    const tries = this.countTry(userId);
    const record = async (result: 'APPROVED' | 'DENIED' | 'ERROR', errorMessage?: string) => {
      await this.prisma.signingLog.create({
        data: {
          connectionId: null,
          userId,
          connectionName: 'Account',
          clientPubkey: '',
          method: 'key_export',
          result,
          durationMs: Date.now() - start,
          errorMessage,
          metadata: { keyId, publicKey: key.publicKey, format: request.format },
        },
      });
      // Not waited for: with Redis away it does not come back, and the answer must.
      void this.eventsService.publishUserActivity(userId);
    };
    const name = `${key.publicKey.slice(0, 12)}...`;

    if (!(await this.proves(userId, request))) {
      this.logger.warn(`Refused to export key ${name}: ${WRONG_PROOF}`);
      await record('DENIED', WRONG_PROOF);
      throw new UnauthorizedException(WRONG_PROOF);
    }
    tries.failed = 0;

    // Said only to someone who has just given the right password, so it is no way to guess it.
    if (request.format === 'ncryptsec' && samePassword(request.filePassword, request.password)) {
      await record('DENIED', 'The login password was chosen for the backup');
      throw new BadRequestException(
        'Choose another password for the backup: whoever gets hold of it could find out your login password from it',
      );
    }

    let exported: string;
    try {
      exported = this.encode(key, request);
    } catch {
      // The cause is not passed on: the text of an error from in there may hold a piece of the key.
      this.logger.error(`Could not export key ${name}: it does not decrypt to what it should`);
      await record('ERROR', 'The stored key could not be read');
      throw new InternalServerErrorException('The stored key could not be read');
    }
    // Before the key goes out, and not caught: an export that cannot be recorded does not happen.
    await record('APPROVED');
    this.logger.warn(`Exported key ${name} as ${request.format}`);
    return { format: request.format, key: exported };
  }

  /** The account as it is now, not as the session says: 2FA may have been turned on since. */
  private async proves(userId: string, { password, code }: KeyExportRequest): Promise<boolean> {
    const user = await this.usersService.findById(userId);
    if (!(await this.usersService.verifyPassword(user, password))) return false;
    if (!user.totpEnabled) return true;
    if (!user.totpSecret || !code) return false;
    if (!this.totpService.verifyToken(user.totpSecret, code, user.id)) return false;
    // Nothing is awaited from here to the end, so of two requests with one code only the first passes.
    const now = Date.now();
    for (const [id, u] of this.usedCodes) if (u.until <= now) this.usedCodes.delete(id);
    if (this.usedCodes.get(userId)?.code === code) return false;
    this.usedCodes.set(userId, { code, until: now + USED_CODE_MS });
    return true;
  }

  private encode(
    key: { encryptedNsec: string; publicKey: string },
    request: KeyExportRequest,
  ): string {
    const secret = hexToBytes(this.encryption.decryptFor('nsec', key.encryptedNsec));
    try {
      // A backup is looked at when the original is gone, so make sure now that it is the right key.
      if (getPublicKey(secret) !== key.publicKey) {
        throw new Error('The stored key does not match its public key');
      }
      return request.format === 'ncryptsec'
        ? nip49.encrypt(secret, request.filePassword)
        : nip19.nsecEncode(secret);
    } finally {
      secret.fill(0);
    }
  }

  /**
   * On top of the per-address limit on the route, since a stolen session can be used from many
   * addresses. Counted before the password is checked, so tries sent all at once count too. Exports
   * that work are bounded as well: encrypting one takes about a second in which nothing else is signed.
   */
  private countTry(userId: string): { failed: number } {
    const now = Date.now();
    for (const [id, t] of this.tries) if (t.until <= now) this.tries.delete(id);
    const t = this.tries.get(userId) ?? { failed: 0, all: 0, until: now + TRIES_WINDOW_MS };
    if (t.failed >= MAX_FAILED_TRIES || t.all >= MAX_EXPORTS) {
      throw new HttpException(
        'Too many tries to export a key. Wait 15 minutes.',
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
    t.failed++;
    t.all++;
    this.tries.set(userId, t);
    return t;
  }
}
