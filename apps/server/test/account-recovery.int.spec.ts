import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import * as argon2 from 'argon2';
import { PrismaService } from '../src/prisma/prisma.service.js';
import { UsersService } from '../src/users/users.service.js';
import { recoverAccount } from '../src/users/account-recovery.js';
import { RecoveryCodesService, generateRecoveryCodes } from '../src/auth/recovery-codes.service.js';

/**
 * DB integration test for the ways back into an account: recovery codes and the server command.
 *
 * Opt-in like the other integration specs: RUN_DB_TESTS=1 and a Postgres reachable via DATABASE_URL
 * with the migrations applied (`pnpm test:integration`). Proves what mocked unit tests cannot: that a
 * code works once even when it is sent several times at the same moment, that replaced codes are gone,
 * and that one account's recovery leaves every other account alone.
 */
const RUN = process.env['RUN_DB_TESTS'] === '1';

describe.skipIf(!RUN)('account recovery (DB integration)', () => {
  let prisma: PrismaService;
  let users: UsersService;
  let service: RecoveryCodesService;

  beforeAll(async () => {
    prisma = new PrismaService();
    await prisma.onModuleInit();
    users = new UsersService(prisma);
    service = new RecoveryCodesService(prisma);
  });

  afterAll(async () => {
    if (prisma) await prisma.onModuleDestroy();
  });

  beforeEach(async () => {
    await prisma.signingLog.deleteMany();
    await prisma.bunkerConnection.deleteMany();
    await prisma.nsecKey.deleteMany();
    await prisma.user.deleteMany();
  });

  const seedSession = (userId: string) =>
    prisma.session.create({
      data: {
        userId,
        refreshTokenHash: `rt-${Math.random()}`,
        expiresAt: new Date(Date.now() + 60_000),
      },
    });

  /** An account with TOTP on, ten codes, one session and one passkey. */
  async function seed(username: string) {
    const user = await prisma.user.create({
      data: { username, passwordHash: await argon2.hash('old-password') },
    });
    const { codes, hashes } = generateRecoveryCodes(user.id);
    await users.enableTotp(user.id, 'encrypted-secret', hashes);
    await prisma.signingLog.deleteMany({ where: { userId: user.id } });
    await seedSession(user.id);
    await prisma.passkey.create({
      data: {
        userId: user.id,
        credentialId: `cred-${username}`,
        credentialPublicKey: Buffer.from('pk'),
      },
    });
    return { user, codes };
  }

  /** Everything about an account that a recovery could touch. */
  const state = async (id: string) => ({
    user: await prisma.user.findUniqueOrThrow({ where: { id } }),
    codes: await prisma.recoveryCode.count({ where: { userId: id } }),
    sessions: await prisma.session.count({ where: { userId: id } }),
    passkeys: await prisma.passkey.count({ where: { userId: id } }),
    logs: await prisma.signingLog.findMany({
      where: { userId: id },
      orderBy: { createdAt: 'asc' },
    }),
  });

  describe('recovery codes', () => {
    it('stores no code, only its hash', async () => {
      const { user, codes } = await seed('alice');
      const stored = await prisma.recoveryCode.findMany({ where: { userId: user.id } });
      expect(stored).toHaveLength(10);
      const text = JSON.stringify(stored);
      for (const code of codes) {
        expect(text).not.toContain(code);
        expect(text).not.toContain(code.replace(/-/g, ''));
      }
    });

    it('takes each code once, counts down and records the use', async () => {
      const { user, codes } = await seed('alice');
      await expect(service.use(user.id, codes[0]!, { ipAddress: '192.0.2.1' })).resolves.toBe(9);
      await expect(service.use(user.id, codes[0]!)).resolves.toBeNull();
      await expect(service.use(user.id, codes[1]!.toLowerCase())).resolves.toBe(8);
      await expect(service.countLeft(user.id)).resolves.toBe(8);

      const { logs } = await state(user.id);
      expect(logs.map((l) => `${l.method} ${l.result}`)).toEqual([
        'recovery_code APPROVED',
        'recovery_code DENIED',
        'recovery_code APPROVED',
      ]);
      expect(logs[0]).toMatchObject({
        connectionId: null,
        connectionName: 'Account',
        result: 'APPROVED',
        metadata: { codesLeft: 9, ipAddress: '192.0.2.1' },
      });
      expect(JSON.stringify(logs)).not.toContain(codes[0]);
    });

    it('lets exactly one of many simultaneous uses of one code through', async () => {
      const { user, codes } = await seed('alice');
      const results = await Promise.all(
        Array.from({ length: 8 }, () => service.use(user.id, codes[0]!)),
      );
      expect(results.filter((r) => r !== null)).toEqual([9]);
    });

    it("refuses another account's code and leaves it usable", async () => {
      const alice = await seed('alice');
      const bob = await seed('bob');
      await expect(service.use(bob.user.id, alice.codes[0]!)).resolves.toBeNull();
      await expect(service.use(alice.user.id, alice.codes[0]!)).resolves.toBe(9);
    });

    it('replaces all codes: the old stop, ten new ones work', async () => {
      const { user, codes } = await seed('alice');
      await service.use(user.id, codes[0]!);
      const fresh = await service.replace(user.id);
      await expect(service.countLeft(user.id)).resolves.toBe(10);
      await expect(service.use(user.id, codes[1]!)).resolves.toBeNull();
      await expect(service.use(user.id, fresh[0]!)).resolves.toBe(9);
    });

    it('never leaves more than ten codes after simultaneous replacements', async () => {
      const { user } = await seed('alice');
      await Promise.all(Array.from({ length: 5 }, () => service.replace(user.id)));
      await expect(service.countLeft(user.id)).resolves.toBe(10);
    });

    it('makes none for an account without TOTP, and turning TOTP off deletes them', async () => {
      const { user, codes } = await seed('alice');
      await users.disableTotp(user.id);
      expect((await state(user.id)).logs.map((l) => l.method)).toEqual(['totp_off']);
      await expect(service.countLeft(user.id)).resolves.toBe(0);
      await expect(service.use(user.id, codes[0]!)).resolves.toBeNull();
      await expect(service.replace(user.id)).rejects.toThrow('TOTP not enabled');
      await expect(service.countLeft(user.id)).resolves.toBe(0);
    });
  });

  describe('re-encrypting a TOTP secret', () => {
    it('replaces only the secret it read, and never turns TOTP back on', async () => {
      const { user } = await seed('alice');
      await users.updateTotpSecret(user.id, 'encrypted-secret', 'same-secret-new-key');
      expect((await state(user.id)).user.totpSecret).toBe('same-secret-new-key');

      await users.updateTotpSecret(user.id, 'encrypted-secret', 'late');
      expect((await state(user.id)).user.totpSecret).toBe('same-secret-new-key');

      await users.disableTotp(user.id);
      await users.updateTotpSecret(user.id, 'same-secret-new-key', 'late');
      expect((await state(user.id)).user).toMatchObject({ totpSecret: null, totpEnabled: false });
    });
  });

  describe('server command', () => {
    it('sets a new password, ends the sessions and changes nothing else', async () => {
      const { user } = await seed('alice');
      const result = await recoverAccount(
        prisma,
        { username: 'alice', newPassword: 'new-password' },
        0,
      );
      expect(result).toEqual({ passwordChanged: true, totpEnabled: true, passkeys: 1 });

      const after = await state(user.id);
      await expect(argon2.verify(after.user.passwordHash, 'new-password')).resolves.toBe(true);
      await expect(argon2.verify(after.user.passwordHash, 'old-password')).resolves.toBe(false);
      expect(after).toMatchObject({ codes: 10, sessions: 0, passkeys: 1 });
      expect(after.user).toMatchObject({ totpEnabled: true, totpSecret: 'encrypted-secret' });
      expect(after.logs).toHaveLength(1);
      expect(after.logs[0]).toMatchObject({
        method: 'account_recovery',
        metadata: { passwordChanged: true, totpDisabled: false },
      });
      expect(JSON.stringify(after.logs)).not.toContain('new-password');
    });

    it('turns TOTP off with its codes and keeps the password', async () => {
      const { user } = await seed('alice');
      const result = await recoverAccount(prisma, { username: 'alice', disableTotp: true }, 0);
      expect(result).toEqual({ passwordChanged: false, totpEnabled: false, passkeys: 1 });

      const after = await state(user.id);
      expect(after.user).toMatchObject({ totpEnabled: false, totpSecret: null });
      expect(after).toMatchObject({ codes: 0, sessions: 0, passkeys: 1 });
      await expect(argon2.verify(after.user.passwordHash, 'old-password')).resolves.toBe(true);
    });

    it('leaves every other account as it was', async () => {
      await seed('alice');
      const bob = await seed('bob');
      const before = await state(bob.user.id);
      await recoverAccount(prisma, { username: 'alice', newPassword: 'x', disableTotp: true }, 0);
      await expect(state(bob.user.id)).resolves.toEqual(before);
    });

    it('also undoes what a request already under way writes a moment later', async () => {
      const { user } = await seed('alice');
      const done = recoverAccount(
        prisma,
        { username: 'alice', newPassword: 'new-password', disableTotp: true },
        500,
      );
      await expect
        .poll(async () => (await state(user.id)).sessions, { interval: 20, timeout: 5_000 })
        .toBe(0);
      // A login, a password change and turning TOTP on, each past its check of the old password.
      await seedSession(user.id);
      await prisma.user.update({ where: { id: user.id }, data: { passwordHash: 'late' } });
      await users.enableTotp(user.id, 'late', generateRecoveryCodes(user.id).hashes);
      await expect(done).resolves.toMatchObject({ totpEnabled: false });

      const after = await state(user.id);
      expect(after).toMatchObject({ sessions: 0, codes: 0 });
      expect(after.user).toMatchObject({ totpEnabled: false, totpSecret: null });
      await expect(argon2.verify(after.user.passwordHash, 'new-password')).resolves.toBe(true);
      expect(after.logs.map((l) => l.method)).toEqual(['account_recovery', 'totp_on']);
    });

    it('refuses an unknown user, another spelling of the name, and a call that would do nothing', async () => {
      const { user } = await seed('alice');
      const before = await state(user.id);
      await expect(
        recoverAccount(prisma, { username: 'nobody', newPassword: 'new-password' }, 0),
      ).rejects.toThrow('There is no user named "nobody"');
      await expect(
        recoverAccount(prisma, { username: 'Alice', disableTotp: true }, 0),
      ).rejects.toThrow('There is no user named "Alice"');
      await expect(recoverAccount(prisma, { username: 'alice' }, 0)).rejects.toThrow(
        'Nothing to do',
      );
      await expect(state(user.id)).resolves.toEqual(before);
    });
  });
});
