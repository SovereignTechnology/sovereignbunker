import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import * as argon2 from 'argon2';
import { generateSync } from 'otplib';
import { generateSecretKey, getPublicKey } from 'nostr-tools/pure';
import * as nip19 from 'nostr-tools/nip19';
import * as nip49 from 'nostr-tools/nip49';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Logger } from '@nestjs/common';
import type { KeyExportRequest } from '@bunker46/shared-types';
import {
  KeyExportService,
  MAX_EXPORTS,
  MAX_FAILED_TRIES,
  TRIES_WINDOW_MS,
} from './key-export.service.js';
import { EncryptionService } from '../common/crypto/encryption.service.js';
import { TotpService } from '../auth/totp.service.js';
import { UsersService } from '../users/users.service.js';
import type { EventsService } from '../events/events.service.js';
import type { PrismaService } from '../prisma/prisma.service.js';

/** Real passwords, codes and encryption: only the database is a stand-in. */
describe('KeyExportService', () => {
  const PASSWORD = 'the login password';
  const FILE_PASSWORD = 'another password for the file';
  const secret = generateSecretKey();
  const publicKey = getPublicKey(secret);
  const nsec = nip19.nsecEncode(secret);

  let passwordHash: string;
  let encryption: EncryptionService;
  let totp: TotpService;
  let totpSecret: string;
  let user: Record<string, unknown>;
  let key: { id: string; userId: string; publicKey: string; encryptedNsec: string };
  let log: Array<Record<string, unknown>>;
  let logLines: string[];
  let createLog: ReturnType<typeof vi.fn>;
  let prisma: PrismaService;
  let events: { publishUserActivity: ReturnType<typeof vi.fn> };
  let service: KeyExportService;

  const make = (enabled: boolean) => {
    const users = new UsersService(prisma);
    totp = new TotpService(encryption, users);
    return new KeyExportService(
      prisma,
      users,
      totp,
      encryption,
      events as unknown as EventsService,
      enabled,
    );
  };

  const raw = (over: Partial<KeyExportRequest> = {}) =>
    ({ format: 'nsec', password: PASSWORD, confirmRaw: true, ...over }) as KeyExportRequest;
  const encrypted = (over: Partial<KeyExportRequest> = {}) =>
    ({
      format: 'ncryptsec',
      password: PASSWORD,
      filePassword: FILE_PASSWORD,
      ...over,
    }) as KeyExportRequest;
  const status = async (p: Promise<unknown>) => {
    try {
      await p;
      return 200;
    } catch (err) {
      return (err as { getStatus?: () => number }).getStatus?.() ?? 500;
    }
  };
  const with2fa = () => {
    totpSecret = totp.generateSecret();
    user['totpEnabled'] = true;
    user['totpSecret'] = encryption.encryptFor('totp', totpSecret);
  };
  const code = () => generateSync({ secret: totpSecret });
  /** To the next code: one is good for a single export. Needs fake dates. */
  const nextCode = () => vi.setSystemTime(Date.now() + 30_000);
  /** A six-digit code that is certainly not valid now. */
  const wrongCode = () => {
    const now = Date.now();
    const near = [-60, -30, 0, 30, 60].map((s) =>
      generateSync({ secret: totpSecret, epoch: Math.floor(now / 1000) + s }),
    );
    return ['000000', '111111', '222222', '333333', '444444', '555555'].find(
      (c) => !near.includes(c),
    )!;
  };

  beforeAll(async () => {
    process.env['ENCRYPTION_KEY'] = 'a test passphrase that is long enough 1';
    encryption = new EncryptionService();
    passwordHash = await argon2.hash(PASSWORD);
  });

  beforeEach(() => {
    logLines = [];
    for (const level of ['log', 'warn', 'error', 'debug', 'verbose'] as const) {
      vi.spyOn(Logger.prototype, level).mockImplementation((...args: unknown[]) => {
        logLines.push(args.map(String).join(' '));
      });
    }
    user = { id: 'user-1', passwordHash, totpEnabled: false, totpSecret: null };
    key = {
      id: 'key-1',
      userId: 'user-1',
      publicKey,
      encryptedNsec: encryption.encryptFor('nsec', bytesToHex(secret)),
    };
    log = [];
    createLog = vi.fn(async ({ data }: { data: Record<string, unknown> }) => {
      log.push(data);
      return data;
    });
    prisma = {
      user: { findUnique: vi.fn(async () => user) },
      nsecKey: {
        findFirst: vi.fn(async ({ where }: { where: { id: string; userId: string } }) =>
          where.id === key.id && where.userId === key.userId ? key : null,
        ),
      },
      signingLog: { create: createLog },
    } as unknown as PrismaService;
    events = { publishUserActivity: vi.fn().mockResolvedValue(undefined) };
    service = make(true);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  describe('on a server that does not allow it', () => {
    it('gives nothing out, whatever is presented, and does not even look', async () => {
      service = make(false);
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(403);
      expect(prisma.nsecKey.findFirst).not.toHaveBeenCalled();
      expect(log).toEqual([]);
      expect(await service.status('user-1')).toEqual({ enabled: false, needsCode: false });
    });
  });

  describe('with the right proof', () => {
    it('gives the key encrypted under the password for the file', async () => {
      const out = await service.exportKey('user-1', 'key-1', encrypted());
      expect(out.format).toBe('ncryptsec');
      expect(out.key.startsWith('ncryptsec1')).toBe(true);
      expect(nip49.decrypt(out.key, FILE_PASSWORD)).toEqual(secret);
      expect(() => nip49.decrypt(out.key, PASSWORD)).toThrow();
    });

    it('gives the raw key when that was asked for', async () => {
      expect(await service.exportKey('user-1', 'key-1', raw())).toEqual({
        format: 'nsec',
        key: nsec,
      });
    });

    it('asks for the code as well when the account has 2FA', async () => {
      with2fa();
      expect(await service.status('user-1')).toEqual({ enabled: true, needsCode: true });
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(401);
      expect(await status(service.exportKey('user-1', 'key-1', raw({ code: wrongCode() })))).toBe(
        401,
      );
      expect((await service.exportKey('user-1', 'key-1', raw({ code: code() }))).key).toBe(nsec);
    });

    it('asks every time: one export opens nothing for the next, and its code is used up', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      with2fa();
      const used = code();
      expect(await status(service.exportKey('user-1', 'key-1', raw({ code: used })))).toBe(200);
      expect(await status(service.exportKey('user-1', 'key-1', raw({ code: used })))).toBe(401);
      nextCode();
      expect(await status(service.exportKey('user-1', 'key-1', raw({ code: code() })))).toBe(200);
      nextCode();
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(401);
      expect(
        await status(service.exportKey('user-1', 'key-1', raw({ password: 'x', code: code() }))),
      ).toBe(401);
    });

    it('gives one code to one of two requests sent at once', async () => {
      with2fa();
      const used = code();
      const both = await Promise.all(
        [1, 2].map(() => status(service.exportKey('user-1', 'key-1', raw({ code: used })))),
      );
      expect(both.sort()).toEqual([200, 401]);
    });

    it('refuses the login password for the backup, in any spelling NIP-49 takes for it', async () => {
      const wide = PASSWORD.replace('login', 'ｌｏｇｉｎ');
      expect(wide).not.toBe(PASSWORD);
      for (const filePassword of [PASSWORD, wide]) {
        const same = encrypted({ filePassword });
        expect(await status(service.exportKey('user-1', 'key-1', same))).toBe(400);
        expect(log.pop()).toMatchObject({ method: 'key_export', result: 'DENIED' });
      }
      // Told only to someone who knows the password: a guess gets the same answer as any other.
      const guess = encrypted({ password: 'a wrong guess', filePassword: 'a wrong guess' });
      expect(await status(service.exportKey('user-1', 'key-1', guess))).toBe(401);
    });
  });

  describe('with the wrong proof', () => {
    it('does not say what was wrong', async () => {
      with2fa();
      const texts = new Set<string>();
      for (const over of [
        { password: 'wrong', code: code() },
        { password: 'wrong' },
        { code: wrongCode() },
        {},
      ]) {
        await service.exportKey('user-1', 'key-1', raw(over)).catch((e: Error) => {
          texts.add(e.message);
        });
      }
      expect([...texts]).toEqual(['Password or code is wrong']);
    });

    it('never treats 2FA without a stored secret as no 2FA', async () => {
      user['totpEnabled'] = true;
      expect(await status(service.exportKey('user-1', 'key-1', raw({ code: '123456' })))).toBe(401);
    });

    it('a key of another account looks like one that does not exist, and costs no try', async () => {
      const other = { ...key, id: 'key-2', userId: 'user-2' };
      key = other;
      expect(await status(service.exportKey('user-1', 'key-2', raw()))).toBe(404);
      expect(await status(service.exportKey('user-1', 'no-such-key', raw()))).toBe(404);
      expect(log).toEqual([]);
    });

    it(`stops after ${MAX_FAILED_TRIES} failed tries, the right password included, until the time is up`, async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      for (let i = 0; i < MAX_FAILED_TRIES; i++) {
        expect(await status(service.exportKey('user-1', 'key-1', raw({ password: 'no' })))).toBe(
          401,
        );
      }
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(429);
      vi.setSystemTime(Date.now() + TRIES_WINDOW_MS - 1);
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(429);
      vi.setSystemTime(Date.now() + 1);
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(200);
    });

    it(`stops after ${MAX_EXPORTS} exports too: each holds up the signer for a moment`, async () => {
      for (let i = 0; i < MAX_EXPORTS; i++) {
        expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(200);
      }
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(429);
    });

    it('counts tries that are sent all at once', async () => {
      const all = await Promise.all(
        Array.from({ length: 12 }, () =>
          status(service.exportKey('user-1', 'key-1', raw({ password: 'no' }))),
        ),
      );
      expect(all.filter((s) => s === 401)).toHaveLength(MAX_FAILED_TRIES);
      expect(all.filter((s) => s === 429)).toHaveLength(12 - MAX_FAILED_TRIES);
    });

    it('a success starts the count over, and another account has its own', async () => {
      for (let i = 0; i < MAX_FAILED_TRIES - 1; i++) {
        await status(service.exportKey('user-1', 'key-1', raw({ password: 'no' })));
      }
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(200);
      for (let i = 0; i < MAX_FAILED_TRIES; i++) {
        expect(await status(service.exportKey('user-1', 'key-1', raw({ password: 'no' })))).toBe(
          401,
        );
      }
      key = { ...key, userId: 'user-2' };
      expect(await status(service.exportKey('user-2', 'key-1', raw()))).toBe(200);
    });
  });

  describe('the record', () => {
    it('names the key and the form, for a success and for a refusal', async () => {
      await service.exportKey('user-1', 'key-1', encrypted());
      await status(service.exportKey('user-1', 'key-1', raw({ password: 'no' })));
      expect(log).toEqual([
        expect.objectContaining({
          userId: 'user-1',
          connectionId: null,
          connectionName: 'Account',
          method: 'key_export',
          result: 'APPROVED',
          metadata: { keyId: 'key-1', publicKey, format: 'ncryptsec' },
        }),
        expect.objectContaining({
          method: 'key_export',
          result: 'DENIED',
          metadata: { keyId: 'key-1', publicKey, format: 'nsec' },
        }),
      ]);
      expect(events.publishUserActivity).toHaveBeenCalledTimes(2);
    });

    it('comes first: without it there is no key', async () => {
      createLog.mockRejectedValue(new Error('database is down'));
      await expect(service.exportKey('user-1', 'key-1', raw())).rejects.toThrow('database is down');
    });

    it('does not keep the answer back when live updates are down', async () => {
      events.publishUserActivity.mockReturnValue(new Promise(() => undefined));
      expect((await service.exportKey('user-1', 'key-1', raw())).key).toBe(nsec);
      expect(await status(service.exportKey('user-1', 'key-1', raw({ password: 'no' })))).toBe(401);
    });

    it('holds no secret, and neither does the server log', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      with2fa();
      const used = code();
      const file = await service.exportKey('user-1', 'key-1', encrypted({ code: used }));
      nextCode();
      expect((await service.exportKey('user-1', 'key-1', raw({ code: code() }))).key).toBe(nsec);
      await status(service.exportKey('user-1', 'key-1', raw({ password: 'a wrong guess' })));
      const written = JSON.stringify(log) + logLines.join('\n');
      expect(logLines.length).toBeGreaterThan(0);
      for (const s of [nsec, bytesToHex(secret), file.key, PASSWORD, FILE_PASSWORD, used]) {
        expect(written).not.toContain(s);
      }
      expect(written).not.toContain('a wrong guess');
    });
  });

  it('refuses, and records it, when what is stored is not the key its public key names', async () => {
    const stored = [encryption.encryptFor('nsec', bytesToHex(generateSecretKey())), 'v2:broken'];
    for (const encryptedNsec of stored) {
      key.encryptedNsec = encryptedNsec;
      expect(await status(service.exportKey('user-1', 'key-1', raw()))).toBe(500);
      expect(log.pop()).toMatchObject({ method: 'key_export', result: 'ERROR' });
    }
  });
});
