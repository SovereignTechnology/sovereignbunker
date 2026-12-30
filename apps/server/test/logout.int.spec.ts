import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { PrismaService } from '../src/prisma/prisma.service.js';
import { ConnectionsService } from '../src/connections/connections.service.js';
import type { EncryptionService } from '../src/common/crypto/encryption.service.js';
import type { EventsService } from '../src/events/events.service.js';

/**
 * DB integration test for NIP-46 `logout`: the `logged_out_at` column and pairing the same app key
 * again, against the schema the migrations actually build.
 *
 * Opt-in like the other integration specs: RUN_DB_TESTS=1 and a Postgres reachable via DATABASE_URL
 * with the migrations applied (`pnpm test:integration`). Proves what mocked unit tests cannot: that
 * the unique index on app key and signer key lets an app that logged out come back, keeps out one the
 * operator revoked, and lets only one of two pairings at the same moment through.
 */
const RUN = process.env['RUN_DB_TESTS'] === '1';

describe.skipIf(!RUN)('logout (DB integration)', () => {
  let prisma: PrismaService;
  let service: ConnectionsService;

  beforeAll(async () => {
    prisma = new PrismaService();
    await prisma.onModuleInit();
    service = new ConnectionsService(
      prisma,
      { hmacSecret: (v: string) => `hmac:${v}` } as unknown as EncryptionService,
      { publishUserActivity: async () => undefined } as unknown as EventsService,
    );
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

  async function pair() {
    const user = await prisma.user.create({
      data: { username: `logout-${Date.now()}-${Math.random()}`, passwordHash: 'x' },
    });
    const key = await prisma.nsecKey.create({
      data: { userId: user.id, publicKey: `pk-${Math.random()}`, encryptedNsec: 'enc' },
    });
    const again = (name: string, secret: string, kind: number) =>
      service.createConnection(user.id, key.id, 'app-key', { name, secret }, [
        { method: 'sign_event', kind },
      ]);
    const conn = await again('First', 'one', 4);
    await service.updateConnectionStatus(conn.id, 'ACTIVE');
    await prisma.signingLog.create({
      data: {
        connectionId: conn.id,
        userId: user.id,
        connectionName: 'First',
        clientPubkey: 'app-key',
        method: 'sign_event',
        result: 'APPROVED',
        durationMs: 1,
      },
    });
    const find = () => service.findByClientAndSigner('app-key', key.publicKey);
    const row = () => prisma.bunkerConnection.findUniqueOrThrow({ where: { id: conn.id } });
    return { conn, again, find, row };
  }

  it('ends the connection: the app is unknown from then on, and the log stays', async () => {
    const { conn, find, row } = await pair();
    expect((await find())?.id).toBe(conn.id);

    await service.logOutConnection(conn.id);

    expect(await find()).toBeNull();
    expect(await row()).toMatchObject({ status: 'REVOKED', loggedOutAt: expect.any(Date) });
    expect(await prisma.signingLog.count({ where: { connectionId: conn.id } })).toBe(1);
  });

  it('does not touch a connection of another app', async () => {
    const mine = await pair();
    const other = await pair();
    await service.logOutConnection(mine.conn.id);
    expect(await other.row()).toMatchObject({ status: 'ACTIVE', loggedOutAt: null });
  });

  it("a late logout does not pass the operator's revoke off as the app's own", async () => {
    const { conn, row } = await pair();
    await service.updateConnectionStatus(conn.id, 'REVOKED');
    await service.logOutConnection(conn.id);
    expect(await row()).toMatchObject({ status: 'REVOKED', loggedOutAt: null });
  });

  it('lets the app back in with a new link: the same row and log, only the new grants', async () => {
    const { conn, again, find } = await pair();
    await service.requestPermissions(conn.id, [{ method: 'nip44_decrypt' }]);
    await service.logOutConnection(conn.id);

    const next = await again('Second', 'two', 1);

    expect(next.id).toBe(conn.id);
    expect(next).toMatchObject({ name: 'Second', status: 'PENDING', loggedOutAt: null });
    expect(next.secret).toBe('hmac:two');
    expect(next.permissions).toHaveLength(1);
    expect(next.permissions[0]).toMatchObject({ method: 'sign_event', kind: 1, allowed: true });
    expect((await find())?.id).toBe(conn.id);
    expect(await prisma.signingLog.count({ where: { connectionId: conn.id } })).toBe(1);
  });

  it('keeps out an app the operator revoked, and one that is still connected', async () => {
    const { conn, again, row } = await pair();
    await expect(again('Second', 'two', 1)).rejects.toThrow();
    await service.updateConnectionStatus(conn.id, 'REVOKED');
    await expect(again('Second', 'two', 1)).rejects.toThrow();
    expect(await row()).toMatchObject({ name: 'First', status: 'REVOKED', secret: 'hmac:one' });
  });

  it('two pairings at the same moment: one gets the row, whole, and the other fails', async () => {
    const { conn, again } = await pair();
    await service.logOutConnection(conn.id);

    const results = await Promise.allSettled([again('A', 'a', 1), again('B', 'b', 7)]);

    expect(results.map((r) => r.status).sort()).toEqual(['fulfilled', 'rejected']);
    const rows = await prisma.bunkerConnection.findMany({
      where: { clientPubkey: 'app-key' },
      include: { permissions: true },
    });
    expect(rows).toHaveLength(1);
    const winner = rows[0]!;
    expect(winner.secret).toBe(winner.name === 'A' ? 'hmac:a' : 'hmac:b');
    expect(winner.permissions.map((p) => p.kind)).toEqual([winner.name === 'A' ? 1 : 7]);
  });
});
