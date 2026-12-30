import { describe, it, expect, beforeEach, vi } from 'vitest';
import { ConflictException, NotFoundException, ForbiddenException } from '@nestjs/common';
import { generateSecretKey, getPublicKey } from 'nostr-tools/pure';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ConnectionsService } from './connections.service.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import type { EncryptionService } from '../common/crypto/encryption.service.js';
import type { EventsService } from '../events/events.service.js';

describe('ConnectionsService', () => {
  let service: ConnectionsService;
  let prisma: Partial<PrismaService>;
  let encryption: Partial<EncryptionService>;
  let eventsService: Partial<EventsService>;

  beforeEach(() => {
    prisma = {
      nsecKey: {
        create: vi.fn().mockResolvedValue({ id: 'key-1', publicKey: 'pub', label: 'My Key' }),
        findMany: vi.fn().mockResolvedValue([]),
        findUnique: vi.fn().mockResolvedValue(null),
        findFirst: vi.fn().mockResolvedValue(null),
        delete: vi.fn().mockResolvedValue(undefined),
      },
      bunkerConnection: {
        create: vi.fn().mockResolvedValue({ id: 'conn-1', status: 'PENDING' }),
        findMany: vi.fn().mockResolvedValue([]),
        findUnique: vi.fn().mockResolvedValue(null),
        findUniqueOrThrow: vi
          .fn()
          .mockResolvedValue({ id: 'conn-1', status: 'PENDING', permissions: [] }),
        findFirst: vi.fn().mockResolvedValue(null),
        update: vi.fn().mockResolvedValue({}),
        updateMany: vi.fn().mockResolvedValue({ count: 1 }),
        delete: vi.fn().mockResolvedValue(undefined),
        count: vi.fn().mockResolvedValue(0),
      },
      connectionPermission: {
        deleteMany: vi.fn().mockResolvedValue({ count: 0 }),
        createMany: vi.fn().mockResolvedValue({ count: 0 }),
        updateMany: vi.fn().mockResolvedValue({ count: 0 }),
        findMany: vi.fn().mockResolvedValue([]),
      },
    };
    // An interactive transaction: the callback gets a client, here the same mocks.
    (prisma as unknown as { $transaction: unknown }).$transaction = vi.fn(
      async (fn: (tx: unknown) => unknown) => fn(prisma),
    );
    encryption = {
      encrypt: vi.fn().mockReturnValue('encrypted'),
      decrypt: vi.fn().mockReturnValue('nsec-hex'),
      encryptFor: vi.fn().mockReturnValue('encrypted'),
      decryptFor: vi.fn().mockReturnValue('nsec-hex'),
      hmacSecret: vi.fn((secret: string) => `hmac:${secret}`),
    };
    eventsService = { publishUserActivity: vi.fn().mockResolvedValue(undefined) };
    service = new ConnectionsService(
      prisma as PrismaService,
      encryption as EncryptionService,
      eventsService as EventsService,
    );
  });

  describe('addNsecKey', () => {
    const sk = generateSecretKey();
    const nsecHex = bytesToHex(sk);
    const pubkey = getPublicKey(sk);

    it('should encrypt and create nsec key', async () => {
      const result = await service.addNsecKey('user-1', nsecHex, pubkey, 'Label');
      expect(encryption.encryptFor).toHaveBeenCalledWith('nsec', nsecHex);
      expect(prisma.nsecKey?.create).toHaveBeenCalledWith({
        data: { userId: 'user-1', publicKey: pubkey, encryptedNsec: 'encrypted', label: 'Label' },
      });
      expect(result).toMatchObject({ id: 'key-1', publicKey: 'pub' });
    });

    it('rejects a malformed nsec', async () => {
      await expect(service.addNsecKey('user-1', 'nsec-hex', pubkey, 'Label')).rejects.toThrow(
        /64 lowercase hex/,
      );
      expect(prisma.nsecKey?.create).not.toHaveBeenCalled();
    });

    it('rejects a public key that does not match the nsec', async () => {
      const otherHex = 'aa'.repeat(32);
      await expect(service.addNsecKey('user-1', nsecHex, otherHex, 'Label')).rejects.toThrow(
        /does not match/,
      );
      expect(prisma.nsecKey?.create).not.toHaveBeenCalled();
    });
  });

  describe('logOutConnection', () => {
    it('ends an open connection and says that the app did it', async () => {
      await service.logOutConnection('conn-1');
      expect(prisma.bunkerConnection!.updateMany).toHaveBeenCalledWith({
        // Not one that is revoked already: that word was the operator's.
        where: { id: 'conn-1', status: { in: ['ACTIVE', 'PENDING'] } },
        data: { status: 'REVOKED', loggedOutAt: expect.any(Date) },
      });
    });
  });

  describe('updateConnectionStatus', () => {
    it.each(['ACTIVE', 'REVOKED'] as const)('%s is not the word of the app', async (status) => {
      await service.updateConnectionStatus('conn-1', status);
      expect(prisma.bunkerConnection!.update).toHaveBeenCalledWith({
        where: { id: 'conn-1' },
        data: { status, loggedOutAt: null },
      });
    });
  });

  describe('createConnection', () => {
    describe('for an app that logged out and kept its key', () => {
      beforeEach(() => {
        vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
          id: 'key-1',
          userId: 'user-1',
        } as never);
      });

      it('takes over the row it left, with nothing of the old session', async () => {
        vi.mocked(prisma.bunkerConnection!.findFirst!).mockResolvedValue({ id: 'old-1' } as never);
        await service.createConnection(
          'user-1',
          'key-1',
          'client-pub',
          { name: 'App', secret: 's3cret' },
          [{ method: 'sign_event', kind: 1 }],
        );

        const loggedOut = {
          nsecKeyId: 'key-1',
          clientPubkey: 'client-pub',
          status: 'REVOKED',
          loggedOutAt: { not: null },
        };
        expect(prisma.bunkerConnection!.findFirst).toHaveBeenCalledWith({
          where: loggedOut,
          select: { id: true },
        });
        expect(prisma.bunkerConnection!.updateMany).toHaveBeenCalledWith({
          where: { ...loggedOut, id: 'old-1' },
          data: {
            name: 'App',
            logoUrl: null,
            relays: [],
            secret: 'hmac:s3cret',
            remotePubkey: null,
            approvalMode: 'DENY',
            status: 'PENDING',
            loggedOutAt: null,
          },
        });
        expect(prisma.connectionPermission!.deleteMany).toHaveBeenCalledWith({
          where: { connectionId: 'old-1' },
        });
        expect(prisma.connectionPermission!.createMany).toHaveBeenCalledWith({
          data: [{ connectionId: 'old-1', method: 'sign_event', kind: 1, allowed: true }],
        });
        expect(prisma.bunkerConnection!.create).not.toHaveBeenCalled();
      });

      it('leaves the row alone when another pairing was faster', async () => {
        vi.mocked(prisma.bunkerConnection!.findFirst!).mockResolvedValue({ id: 'old-1' } as never);
        vi.mocked(prisma.bunkerConnection!.updateMany!).mockResolvedValue({ count: 0 } as never);
        await service.createConnection('user-1', 'key-1', 'client-pub', { name: 'App' }, []);
        expect(prisma.connectionPermission!.deleteMany).not.toHaveBeenCalled();
        // The unique index then refuses the second row.
        expect(prisma.bunkerConnection!.create).toHaveBeenCalledTimes(1);
      });
    });

    it('should create connection, seed default permissions and publish activity', async () => {
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);

      await service.createConnection('user-1', 'key-1', 'client-pub', { name: 'App' });

      // C1: ownership of the nsec key is verified, scoped by the authenticated userId.
      expect(prisma.nsecKey?.findFirst).toHaveBeenCalledWith({
        where: { id: 'key-1', userId: 'user-1' },
      });
      expect(prisma.bunkerConnection?.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            userId: 'user-1',
            nsecKeyId: 'key-1',
            clientPubkey: 'client-pub',
            name: 'App',
            status: 'PENDING',
          }),
        }),
      );
      // H2: a conservative default permission set is seeded so the connection is not fail-open.
      const seedArg = vi.mocked(prisma.connectionPermission!.createMany!).mock.calls[0]?.[0] as {
        data: Array<{ connectionId: string; method: string; kind: number | null }>;
      };
      expect(seedArg.data.length).toBeGreaterThan(0);
      expect(seedArg.data.every((p) => p.connectionId === 'conn-1')).toBe(true);
      expect(seedArg.data.every((p) => p.method === 'sign_event')).toBe(true);
      expect(seedArg.data.map((p) => p.kind)).toEqual([1, 6, 7, 16]);
      expect(eventsService.publishUserActivity).toHaveBeenCalledWith('user-1');
    });

    it('seeds the operator-chosen permissions (granted) instead of the defaults when provided', async () => {
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);

      // Operator picked these while generating the bunker:// URI (operator-authoritative seed).
      await service.createConnection('user-1', 'key-1', 'client-pub', { name: 'App' }, [
        { method: 'sign_event', kind: 30078 },
        { method: 'nip44_decrypt' },
      ]);

      const seedArg = vi.mocked(prisma.connectionPermission!.createMany!).mock.calls[0]?.[0] as {
        data: Array<{
          connectionId: string;
          method: string;
          kind: number | null;
          allowed: boolean;
        }>;
      };
      expect(seedArg.data).toEqual([
        { connectionId: 'conn-1', method: 'sign_event', kind: 30078, allowed: true },
        { connectionId: 'conn-1', method: 'nip44_decrypt', kind: null, allowed: true },
      ]);
    });

    it('an empty operator-chosen list is a real choice: the connection starts able to do nothing', async () => {
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);

      await service.createConnection('user-1', 'key-1', 'client-pub', { name: 'App' }, []);

      // The UI says "starts able to do nothing until you grant some"; that is what is stored.
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });

    it('only an omitted list falls back to the conservative defaults', async () => {
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);

      await service.createConnection('user-1', 'key-1', 'client-pub', { name: 'App' }, undefined);

      const seedArg = vi.mocked(prisma.connectionPermission!.createMany!).mock.calls[0]?.[0] as {
        data: Array<{ method: string; kind: number | null }>;
      };
      expect(seedArg.data.map((p) => p.kind)).toEqual([1, 6, 7, 16]);
    });

    it('does not seed the same permission twice, kind-less rows included', async () => {
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);

      await service.createConnection('user-1', 'key-1', 'client-pub', { name: 'App' }, [
        { method: 'nip44_decrypt' },
        { method: 'nip44_decrypt' },
        { method: 'sign_event', kind: 1 },
        { method: 'sign_event', kind: 1 },
      ]);

      const seedArg = vi.mocked(prisma.connectionPermission!.createMany!).mock.calls[0]?.[0] as {
        data: Array<{ method: string; kind: number | null }>;
      };
      expect(seedArg.data).toHaveLength(2);
    });

    it('creates the connection and seeds its permissions in ONE transaction, so a seed that fails leaves no orphan row behind', async () => {
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);
      const tx = {
        bunkerConnection: {
          findFirst: vi.fn().mockResolvedValue(null),
          create: vi.fn().mockResolvedValue({ id: 'conn-9' }),
        },
        connectionPermission: { createMany: vi.fn().mockResolvedValue({ count: 1 }) },
      };
      const run = vi.mocked(
        (prisma as unknown as { $transaction: (fn: (t: unknown) => unknown) => unknown })
          .$transaction,
      );
      run.mockImplementationOnce(async (fn) => fn(tx));

      await service.createConnection('user-1', 'key-1', 'client-pub', { name: 'App' }, [
        { method: 'sign_event', kind: 1 },
      ]);

      expect(run).toHaveBeenCalledTimes(1);
      expect(tx.bunkerConnection.create).toHaveBeenCalledTimes(1);
      expect(tx.connectionPermission.createMany).toHaveBeenCalledWith({
        data: [{ connectionId: 'conn-9', method: 'sign_event', kind: 1, allowed: true }],
      });
      // Nothing went around the transaction.
      expect(tx.bunkerConnection.findFirst).toHaveBeenCalledTimes(1);
      expect(prisma.bunkerConnection?.findFirst).not.toHaveBeenCalled();
      expect(prisma.bunkerConnection?.create).not.toHaveBeenCalled();
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });

    it('defaults the approval mode to DENY, so existing behaviour is the default', async () => {
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);
      await service.createConnection('user-1', 'key-1', 'client-pub', { name: 'App' });
      expect(prisma.bunkerConnection?.create).toHaveBeenCalledWith(
        expect.objectContaining({ data: expect.objectContaining({ approvalMode: 'DENY' }) }),
      );
    });

    it('stores the approval mode it is given', async () => {
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);
      await service.createConnection('user-1', 'key-1', 'client-pub', {
        name: 'App',
        approvalMode: 'ASK',
      });
      expect(prisma.bunkerConnection?.create).toHaveBeenCalledWith(
        expect.objectContaining({ data: expect.objectContaining({ approvalMode: 'ASK' }) }),
      );
    });

    it('should throw NotFoundException when the nsec key does not belong to the user (C1)', async () => {
      // findFirst scoped by { id, userId } returns null for a foreign or non-existent key.
      vi.mocked(prisma.nsecKey!.findFirst!).mockResolvedValue(null as never);

      await expect(
        service.createConnection('attacker', 'victim-key', 'client-pub', { name: 'Evil' }),
      ).rejects.toThrow(NotFoundException);

      // The connection is never created and no key is bound.
      expect(prisma.bunkerConnection?.create).not.toHaveBeenCalled();
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });
  });

  describe('getConnection', () => {
    it('should throw NotFoundException when connection not found', async () => {
      await expect(service.getConnection('conn-1', 'user-1')).rejects.toThrow(NotFoundException);
    });

    it('should throw when connection belongs to different user', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'other',
      } as never);
      await expect(service.getConnection('conn-1', 'user-1')).rejects.toThrow(NotFoundException);
    });
  });

  describe('toggleLogging', () => {
    it('should throw when connection not found', async () => {
      await expect(service.toggleLogging('conn-1', 'user-1', true)).rejects.toThrow(
        NotFoundException,
      );
    });

    it('should update logging when connection belongs to user', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'user-1',
      } as never);
      await service.toggleLogging('conn-1', 'user-1', true);
      expect(prisma.bunkerConnection?.update).toHaveBeenCalledWith({
        where: { id: 'conn-1' },
        data: { loggingEnabled: true },
      });
    });
  });

  describe('deleteConnection', () => {
    it('should throw when connection not found', async () => {
      await expect(service.deleteConnection('conn-1', 'user-1')).rejects.toThrow(NotFoundException);
    });

    it('should delete when connection belongs to user', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'user-1',
      } as never);
      await service.deleteConnection('conn-1', 'user-1');
      expect(prisma.bunkerConnection?.delete).toHaveBeenCalledWith({ where: { id: 'conn-1' } });
    });
  });

  describe('deleteNsecKey', () => {
    it('should throw NotFoundException when key not found', async () => {
      await expect(service.deleteNsecKey('key-1', 'user-1')).rejects.toThrow(NotFoundException);
    });

    it('should throw ForbiddenException when key has connections', async () => {
      vi.mocked(prisma.nsecKey!.findUnique!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);
      vi.mocked(prisma.bunkerConnection!.count!).mockResolvedValue(1);
      await expect(service.deleteNsecKey('key-1', 'user-1')).rejects.toThrow(ForbiddenException);
    });

    it('should delete key when no connections', async () => {
      vi.mocked(prisma.nsecKey!.findUnique!).mockResolvedValue({
        id: 'key-1',
        userId: 'user-1',
      } as never);
      vi.mocked(prisma.bunkerConnection!.count!).mockResolvedValue(0);
      await service.deleteNsecKey('key-1', 'user-1');
      expect(prisma.nsecKey?.delete).toHaveBeenCalledWith({ where: { id: 'key-1' } });
    });
  });

  describe('setPermissions', () => {
    it('replaces granted permissions while preserving pending requests', async () => {
      await service.setPermissions('conn-1', [
        { method: 'sign_event', kind: 1 },
        { method: 'ping' },
      ]);
      // Only granted rows are cleared; pending rows survive.
      expect(prisma.connectionPermission?.deleteMany).toHaveBeenCalledWith({
        where: { connectionId: 'conn-1', allowed: true },
      });
      // Pending rows for the now-granted method/kinds are dropped to avoid a unique conflict.
      expect(prisma.connectionPermission?.deleteMany).toHaveBeenCalledWith({
        where: {
          connectionId: 'conn-1',
          allowed: false,
          OR: [
            { method: 'sign_event', kind: 1 },
            { method: 'ping', kind: null },
          ],
        },
      });
      expect(prisma.connectionPermission?.createMany).toHaveBeenCalledWith({
        data: [
          { connectionId: 'conn-1', method: 'sign_event', kind: 1, allowed: true },
          { connectionId: 'conn-1', method: 'ping', kind: null, allowed: true },
        ],
      });
    });

    it('replaces the grants in ONE transaction: all of it or none, never the old grants gone and no new ones', async () => {
      const tx = {
        connectionPermission: {
          deleteMany: vi.fn().mockResolvedValue({ count: 0 }),
          createMany: vi.fn().mockResolvedValue({ count: 1 }),
        },
      };
      const run = vi.mocked(
        (prisma as unknown as { $transaction: (fn: (t: unknown) => unknown) => unknown })
          .$transaction,
      );
      run.mockImplementationOnce(async (fn) => fn(tx));

      await service.setPermissions('conn-1', [{ method: 'sign_event', kind: 1 }]);

      expect(run).toHaveBeenCalledTimes(1);
      expect(tx.connectionPermission.deleteMany).toHaveBeenCalledTimes(2);
      expect(tx.connectionPermission.createMany).toHaveBeenCalledTimes(1);
      // Nothing went around the transaction.
      expect(prisma.connectionPermission?.deleteMany).not.toHaveBeenCalled();
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });

    it('a permission listed twice is stored once: a repeat must not break the unique index and wipe the grants', async () => {
      await service.setPermissions('conn-1', [
        { method: 'sign_event', kind: 1 },
        { method: 'sign_event', kind: 1 },
        { method: 'nip44_decrypt' },
        { method: 'nip44_decrypt' },
      ]);
      expect(prisma.connectionPermission?.createMany).toHaveBeenCalledWith({
        data: [
          { connectionId: 'conn-1', method: 'sign_event', kind: 1, allowed: true },
          { connectionId: 'conn-1', method: 'nip44_decrypt', kind: null, allowed: true },
        ],
      });
    });

    it('an empty list revokes every grant and inserts nothing', async () => {
      await service.setPermissions('conn-1', []);
      expect(prisma.connectionPermission?.deleteMany).toHaveBeenCalledWith({
        where: { connectionId: 'conn-1', allowed: true },
      });
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });
  });

  describe('requestPermissions', () => {
    it('records requested permissions as PENDING (allowed=false)', async () => {
      await service.requestPermissions('conn-1', [
        { method: 'sign_event', kind: 1 },
        { method: 'nip44_decrypt' },
      ]);
      expect(prisma.connectionPermission?.createMany).toHaveBeenCalledWith({
        data: [
          { connectionId: 'conn-1', method: 'sign_event', kind: 1, allowed: false },
          { connectionId: 'conn-1', method: 'nip44_decrypt', kind: null, allowed: false },
        ],
        skipDuplicates: true,
      });
    });

    it('is a no-op for an empty request', async () => {
      await service.requestPermissions('conn-1', []);
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });

    it('does not add a second pending row for a method-level request that is already pending', async () => {
      // The unique index treats kind NULL rows as all different, so the database alone would insert
      // a duplicate each time a client retried a denied nip44_decrypt.
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { method: 'nip44_decrypt', kind: null, allowed: false },
      ] as never);
      await service.requestPermissions('conn-1', [{ method: 'nip44_decrypt' }]);
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });

    it('does not add a pending row for a kind that is already pending', async () => {
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { method: 'sign_event', kind: 27235, allowed: false },
      ] as never);
      await service.requestPermissions('conn-1', [{ method: 'sign_event', kind: 27235 }]);
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });

    it('adds only what is new when a request mixes known and unknown permissions', async () => {
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { method: 'sign_event', kind: 1, allowed: false },
      ] as never);
      await service.requestPermissions('conn-1', [
        { method: 'sign_event', kind: 1 },
        { method: 'sign_event', kind: 7 },
        { method: 'sign_event', kind: 7 },
      ]);
      expect(prisma.connectionPermission?.createMany).toHaveBeenCalledWith({
        data: [{ connectionId: 'conn-1', method: 'sign_event', kind: 7, allowed: false }],
        skipDuplicates: true,
      });
    });

    it('keeps at most 50 pending rows per connection: the oldest are dropped to make room', async () => {
      const pending = Array.from({ length: 50 }, (_, i) => ({
        id: `p${String(i).padStart(2, '0')}`,
        method: 'sign_event',
        kind: 1000 + i,
        allowed: false,
      }));
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue(pending as never);
      await service.requestPermissions('conn-1', [
        { method: 'sign_event', kind: 9000 },
        { method: 'sign_event', kind: 9001 },
      ]);
      expect(prisma.connectionPermission?.deleteMany).toHaveBeenCalledWith({
        where: { id: { in: ['p00', 'p01'] } },
      });
      expect(prisma.connectionPermission?.createMany).toHaveBeenCalledTimes(1);
    });

    it('never files more than 50 new pending rows from one request', async () => {
      const many = Array.from({ length: 64 }, (_, i) => ({
        method: 'sign_event' as const,
        kind: i,
      }));
      await service.requestPermissions('conn-1', many);
      const arg = vi.mocked(prisma.connectionPermission!.createMany!).mock.calls[0]![0] as {
        data: unknown[];
      };
      expect(arg.data).toHaveLength(50);
    });

    it('does not touch the table when there is room', async () => {
      await service.requestPermissions('conn-1', [{ method: 'sign_event', kind: 7 }]);
      expect(prisma.connectionPermission?.deleteMany).not.toHaveBeenCalled();
    });

    it('never files a request a grant already covers', async () => {
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { method: 'sign_event', kind: null, allowed: true },
      ] as never);
      await service.requestPermissions('conn-1', [{ method: 'sign_event', kind: 5 }]);
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });
  });

  describe('grantPermissions', () => {
    it("throws NotFound when the connection is not the user's, and grants nothing", async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'someone-else',
      } as never);
      await expect(
        service.grantPermissions('conn-1', 'user-1', [{ method: 'sign_event', kind: 27235 }]),
      ).rejects.toThrow(NotFoundException);
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
      expect(prisma.connectionPermission?.deleteMany).not.toHaveBeenCalled();
    });

    it('refuses to grant on a REVOKED connection: a late "always allow" must not outlive the revoke', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'user-1',
        status: 'REVOKED',
      } as never);
      await expect(
        service.grantPermissions('conn-1', 'user-1', [{ method: 'sign_event', kind: 27235 }]),
      ).rejects.toThrow(ConflictException);
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
      expect(prisma.connectionPermission?.deleteMany).not.toHaveBeenCalled();
    });

    it('grants the permission and drops the pending row it replaces', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'user-1',
      } as never);
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { method: 'sign_event', kind: 27235, allowed: false },
      ] as never);

      await service.grantPermissions('conn-1', 'user-1', [{ method: 'sign_event', kind: 27235 }]);

      expect(prisma.connectionPermission?.deleteMany).toHaveBeenCalledWith({
        where: {
          connectionId: 'conn-1',
          allowed: false,
          OR: [{ method: 'sign_event', kind: 27235 }],
        },
      });
      expect(prisma.connectionPermission?.createMany).toHaveBeenCalledWith({
        data: [{ connectionId: 'conn-1', method: 'sign_event', kind: 27235, allowed: true }],
        skipDuplicates: true,
      });
      expect(eventsService.publishUserActivity).toHaveBeenCalledWith('user-1');
    });

    it('leaves an existing grant alone (no duplicate row)', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'user-1',
      } as never);
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { method: 'nip44_decrypt', kind: null, allowed: true },
      ] as never);
      await service.grantPermissions('conn-1', 'user-1', [{ method: 'nip44_decrypt' }]);
      expect(prisma.connectionPermission?.createMany).not.toHaveBeenCalled();
    });
  });

  describe('setApprovalMode', () => {
    it("throws NotFound for a connection that is not the user's, and changes nothing", async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'someone-else',
      } as never);
      await expect(service.setApprovalMode('conn-1', 'user-1', 'ASK')).rejects.toThrow(
        NotFoundException,
      );
      expect(prisma.bunkerConnection?.update).not.toHaveBeenCalled();
    });

    it('switches the mode for the owner and publishes activity', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'user-1',
      } as never);
      vi.mocked(prisma.bunkerConnection!.update!).mockResolvedValue({
        id: 'conn-1',
        approvalMode: 'ASK',
      } as never);
      await expect(service.setApprovalMode('conn-1', 'user-1', 'ASK')).resolves.toEqual({
        id: 'conn-1',
        approvalMode: 'ASK',
      });
      expect(prisma.bunkerConnection?.update).toHaveBeenCalledWith(
        expect.objectContaining({ where: { id: 'conn-1' }, data: { approvalMode: 'ASK' } }),
      );
      expect(eventsService.publishUserActivity).toHaveBeenCalledWith('user-1');
    });
  });

  describe('approveRequests', () => {
    const owner = () =>
      vi
        .mocked(prisma.bunkerConnection!.findUnique!)
        .mockResolvedValue({ id: 'conn-1', userId: 'user-1' } as never);

    it('throws when the connection does not belong to the user', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'other',
      } as never);
      await expect(
        service.approveRequests('conn-1', 'user-1', [{ method: 'sign_event', kind: 1 }]),
      ).rejects.toThrow(NotFoundException);
      expect(prisma.connectionPermission?.updateMany).not.toHaveBeenCalled();
    });

    it('approves exactly the given requests by flipping allowed to true', async () => {
      owner();
      await service.approveRequests('conn-1', 'user-1', [{ method: 'sign_event', kind: 7 }]);
      expect(prisma.connectionPermission?.updateMany).toHaveBeenCalledWith({
        where: {
          connectionId: 'conn-1',
          allowed: false,
          OR: [{ method: 'sign_event', kind: 7 }],
        },
        data: { allowed: true },
      });
    });

    it('an EMPTY list approves nothing: it is never "all"', async () => {
      owner();
      await service.approveRequests('conn-1', 'user-1', []);
      expect(prisma.connectionPermission?.updateMany).not.toHaveBeenCalled();
    });

    it.each([
      ['a login', { method: 'sign_event', kind: 27235 }],
      ['a profile', { method: 'sign_event', kind: 0 }],
      ['a seal', { method: 'sign_event', kind: 13 }],
      ['wallet connect', { method: 'sign_event', kind: 23194 }],
      ['every kind', { method: 'sign_event' }],
      ['a decrypt', { method: 'nip44_decrypt' }],
      ['an encrypt', { method: 'nip04_encrypt' }],
    ] as const)(
      'approving %s without a confirmation is a 409 and changes nothing',
      async (_n, perm) => {
        owner();
        await expect(service.approveRequests('conn-1', 'user-1', [perm])).rejects.toThrow(
          ConflictException,
        );
        await expect(service.approveRequests('conn-1', 'user-1', [perm], false)).rejects.toThrow(
          ConflictException,
        );
        expect(prisma.connectionPermission?.updateMany).not.toHaveBeenCalled();
      },
    );

    it('one wide request in a list holds the whole list back', async () => {
      owner();
      await expect(
        service.approveRequests('conn-1', 'user-1', [
          { method: 'sign_event', kind: 1 },
          { method: 'sign_event', kind: 27235 },
        ]),
      ).rejects.toThrow(/sign_event:27235/);
      expect(prisma.connectionPermission?.updateMany).not.toHaveBeenCalled();
    });

    it('approves a wide request once it is confirmed', async () => {
      owner();
      await service.approveRequests('conn-1', 'user-1', [{ method: 'nip44_decrypt' }], true);
      expect(prisma.connectionPermission?.updateMany).toHaveBeenCalledWith({
        where: {
          connectionId: 'conn-1',
          allowed: false,
          OR: [{ method: 'nip44_decrypt', kind: null }],
        },
        data: { allowed: true },
      });
    });

    it.each([1, 6, 7, 16])('approves the ordinary kind %i without a confirmation', async (kind) => {
      owner();
      await service.approveRequests('conn-1', 'user-1', [{ method: 'sign_event', kind }]);
      expect(prisma.connectionPermission?.updateMany).toHaveBeenCalledTimes(1);
    });
  });

  describe('approveAllRequests ("Approve all")', () => {
    const owner = () =>
      vi
        .mocked(prisma.bunkerConnection!.findUnique!)
        .mockResolvedValue({ id: 'conn-1', userId: 'user-1' } as never);

    it('throws when the connection does not belong to the user', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'other',
      } as never);
      await expect(service.approveAllRequests('conn-1', 'user-1')).rejects.toThrow(
        NotFoundException,
      );
      expect(prisma.connectionPermission?.updateMany).not.toHaveBeenCalled();
    });

    it('approves the ordinary kinds and LEAVES the wide ones pending, counting them', async () => {
      owner();
      // What a hostile client could have filed: a login, a decrypt, a seal, and a few ordinary kinds.
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { id: 'p1', method: 'sign_event', kind: 1 },
        { id: 'p2', method: 'sign_event', kind: 27235 },
        { id: 'p3', method: 'nip44_decrypt', kind: null },
        { id: 'p4', method: 'sign_event', kind: 7 },
        { id: 'p5', method: 'sign_event', kind: 13 },
        { id: 'p6', method: 'sign_event', kind: null },
      ] as never);

      const result = await service.approveAllRequests('conn-1', 'user-1');

      expect(result).toEqual({ approved: 2, needConfirmation: 4 });
      expect(prisma.connectionPermission?.updateMany).toHaveBeenCalledTimes(1);
      expect(prisma.connectionPermission?.updateMany).toHaveBeenCalledWith({
        where: { id: { in: ['p1', 'p4'] }, connectionId: 'conn-1', allowed: false },
        data: { allowed: true },
      });
    });

    it("reads only this connection's pending rows", async () => {
      owner();
      await service.approveAllRequests('conn-1', 'user-1');
      expect(prisma.connectionPermission?.findMany).toHaveBeenCalledWith(
        expect.objectContaining({ where: { connectionId: 'conn-1', allowed: false } }),
      );
    });

    it('with only wide requests pending, approves nothing', async () => {
      owner();
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { id: 'p1', method: 'sign_event', kind: 27235 },
      ] as never);
      expect(await service.approveAllRequests('conn-1', 'user-1')).toEqual({
        approved: 0,
        needConfirmation: 1,
      });
      expect(prisma.connectionPermission?.updateMany).not.toHaveBeenCalled();
    });
  });

  describe('denyRequests', () => {
    it('throws when the connection does not belong to the user', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'other',
      } as never);
      await expect(service.denyRequests('conn-1', 'user-1')).rejects.toThrow(NotFoundException);
      expect(prisma.connectionPermission?.deleteMany).not.toHaveBeenCalled();
    });

    it('deletes pending requests for the owner', async () => {
      vi.mocked(prisma.bunkerConnection!.findUnique!).mockResolvedValue({
        id: 'conn-1',
        userId: 'user-1',
      } as never);
      await service.denyRequests('conn-1', 'user-1');
      expect(prisma.connectionPermission?.deleteMany).toHaveBeenCalledWith({
        where: { connectionId: 'conn-1', allowed: false },
      });
    });
  });

  describe('getPermissions', () => {
    it('should return mapped permissions', async () => {
      vi.mocked(prisma.connectionPermission!.findMany!).mockResolvedValue([
        { method: 'ping', kind: null },
        { method: 'sign_event', kind: 1 },
      ] as never);
      const result = await service.getPermissions('conn-1');
      expect(result).toEqual([{ method: 'ping' }, { method: 'sign_event', kind: 1 }]);
    });
  });

  describe('touchActivity', () => {
    it('should update lastActivity', async () => {
      await service.touchActivity('conn-1');
      expect(prisma.bunkerConnection?.update).toHaveBeenCalledWith({
        where: { id: 'conn-1' },
        data: { lastActivity: expect.any(Date) },
      });
    });
  });
});

describe('Connection secret handling', () => {
  let service: ConnectionsService;
  let prisma: any;
  let encryption: any;

  beforeEach(() => {
    prisma = {
      nsecKey: {
        findFirst: vi.fn().mockResolvedValue({ id: 'key-1', userId: 'user-1' }),
      },
      bunkerConnection: {
        findFirst: vi.fn().mockResolvedValue(null),
        create: vi.fn().mockResolvedValue({ id: 'conn-1', status: 'PENDING' }),
        findUniqueOrThrow: vi.fn().mockResolvedValue({ id: 'conn-1' }),
        update: vi.fn().mockResolvedValue({}),
      },
      connectionPermission: {
        createMany: vi.fn().mockResolvedValue({ count: 1 }),
      },
      $transaction: vi.fn(),
    };
    prisma.$transaction.mockImplementation(async (fn: (tx: unknown) => unknown) => fn(prisma));
    encryption = {
      hmacSecret: vi.fn((secret: string) => `hmac:${secret}`),
      encryptFor: vi.fn().mockReturnValue('encrypted'),
    };
    const eventsService = { publishUserActivity: vi.fn().mockResolvedValue(undefined) };
    service = new ConnectionsService(prisma, encryption, eventsService as never);
  });

  it('stores an HMAC of the pairing secret, never the plaintext', async () => {
    await service.createConnection('user-1', 'key-1', 'client-pub', {
      name: 'X',
      secret: 's3cret',
    });
    const createData = prisma.bunkerConnection.create.mock.calls[0][0].data;
    expect(createData.secret).toBe('hmac:s3cret');
  });

  it('verifyConnectionSecret accepts hmac-formatted stored secrets and rejects wrong ones', () => {
    expect(service.verifyConnectionSecret('hmac:s3cret', 's3cret')).toEqual({ matched: true });
    expect(service.verifyConnectionSecret('hmac:s3cret', 'nope')).toEqual({ matched: false });
  });

  it('verifyConnectionSecret matches legacy plaintext and flags it for upgrade', () => {
    expect(service.verifyConnectionSecret('s3cret', 's3cret')).toEqual({
      matched: true,
      upgraded: 'hmac:s3cret',
    });
    expect(service.verifyConnectionSecret('s3cret', 'wrong')).toEqual({ matched: false });
  });
});
