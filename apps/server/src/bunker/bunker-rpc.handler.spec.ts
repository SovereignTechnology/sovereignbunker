import { describe, it, expect, beforeEach, vi } from 'vitest';
import { nip19 } from 'nostr-tools';
import { BunkerRpcHandler } from './bunker-rpc.handler.js';
import type { ConnectionsService } from '../connections/connections.service.js';
import type { LoggingService } from '../logging/logging.service.js';
import type { EventsService } from '../events/events.service.js';
import type { EncryptionService } from '../common/crypto/encryption.service.js';
import type { ApprovalOutcome, ApprovalService, HeldRequest } from './approval.service.js';
import type { Nip46Request } from '@bunker46/shared-types';

type Perm = { method: string; kind?: number; allowed?: boolean };

describe('BunkerRpcHandler', () => {
  let handler: BunkerRpcHandler;
  let connections: Partial<ConnectionsService>;
  let loggingService: Partial<LoggingService>;
  let eventsService: Partial<EventsService>;
  let encryption: Partial<EncryptionService>;
  let approvals: {
    open: ReturnType<typeof vi.fn>;
    cancelForConnection: ReturnType<typeof vi.fn>;
    canAsk: boolean;
  };

  const signEvent = vi.fn().mockResolvedValue('{"sig":"deadbeef"}');
  const nip04Encrypt = vi.fn().mockResolvedValue('enc04');
  const nip04Decrypt = vi.fn().mockResolvedValue('dec04');
  const nip44Encrypt = vi.fn().mockResolvedValue('enc44');
  const nip44Decrypt = vi.fn().mockResolvedValue('dec44');
  const getPublicKeyFromNsec = vi.fn().mockReturnValue('signer-pubkey-hex');

  const CLIENT = 'client-pubkey-hex';
  /** A real public key: an encrypt or decrypt is only held for one. */
  const PEER = 'ab'.repeat(32);
  const SIGNER = 'signer-pubkey-hex';

  function makeConnection(
    permissions: Perm[],
    status = 'ACTIVE',
    secret?: string,
    approvalMode: 'DENY' | 'ASK' = 'DENY',
  ) {
    return {
      id: 'conn-1',
      approvalMode,
      userId: 'user-1',
      name: 'Test App',
      clientPubkey: CLIENT,
      status,
      relays: ['wss://relay.example.com'],
      secret,
      permissions: permissions.map((p) => ({
        method: p.method,
        kind: p.kind ?? null,
        allowed: p.allowed ?? true,
      })),
      nsecKey: { encryptedNsec: 'encrypted-nsec' },
    };
  }

  function request(method: string, params: string[] = [], id = 'req-1'): Nip46Request {
    return { id, method, params } as Nip46Request;
  }

  function handle(req: Nip46Request, resolution?: ApprovalOutcome, holdAllowed?: boolean) {
    return handler.handleRequest(
      CLIENT,
      SIGNER,
      req,
      signEvent,
      nip04Encrypt,
      nip04Decrypt,
      nip44Encrypt,
      nip44Decrypt,
      getPublicKeyFromNsec,
      resolution,
      holdAllowed,
    );
  }

  const signEventJson = (kind: number) => JSON.stringify({ kind, content: 'hello', tags: [] });

  beforeEach(() => {
    vi.clearAllMocks();
    connections = {
      findByClientAndSigner: vi.fn().mockResolvedValue(null),
      updateConnectionStatus: vi.fn().mockResolvedValue(undefined as never),
      logOutConnection: vi.fn().mockResolvedValue(undefined as never),
      setPermissions: vi.fn().mockResolvedValue(undefined as never),
      requestPermissions: vi.fn().mockResolvedValue(undefined as never),
      touchActivity: vi.fn().mockResolvedValue(undefined as never),
      createConnection: vi.fn().mockResolvedValue(undefined as never),
      // Mirror the real implementation: plaintext (legacy) or `hmac:`-prefixed stored secrets.
      verifyConnectionSecret: vi.fn((stored: string | null | undefined, presented?: string) => {
        if (!stored || !presented) return { matched: false };
        if (stored.startsWith('hmac:')) {
          return { matched: stored === `hmac:${presented}` };
        }
        return stored === presented
          ? { matched: true, upgraded: `hmac:${presented}` }
          : { matched: false };
      }),
      upgradeConnectionSecret: vi.fn().mockResolvedValue(undefined as never),
    };
    loggingService = { logSigningAction: vi.fn().mockResolvedValue(undefined as never) };
    eventsService = { publishUserActivity: vi.fn().mockResolvedValue(undefined as never) };
    encryption = {
      decrypt: vi.fn().mockReturnValue('nsec-hex'),
      decryptFor: vi.fn().mockReturnValue('nsec-hex'),
      encryptFor: vi.fn().mockReturnValue('encrypted'),
      needsRewrite: vi.fn().mockReturnValue(false),
      hmacSecret: vi.fn((v: string) => `hmac:${v}`),
    };
    approvals = { open: vi.fn(), cancelForConnection: vi.fn().mockReturnValue(0), canAsk: true };
    handler = new BunkerRpcHandler(
      connections as ConnectionsService,
      loggingService as LoggingService,
      eventsService as EventsService,
      encryption as EncryptionService,
      approvals as unknown as ApprovalService,
    );
  });

  describe('unknown / revoked connections', () => {
    it('rejects a non-connect request from an unknown client', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(null as never);
      const res = await handle(request('sign_event', [signEventJson(1)]));
      expect(res).toEqual({ id: 'req-1', error: 'Unknown client' });
      expect(signEvent).not.toHaveBeenCalled();
      // No connection => no activity/logging side effects.
      expect(loggingService.logSigningAction).not.toHaveBeenCalled();
    });

    it('rejects requests on a REVOKED connection', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event' }], 'REVOKED') as never,
      );
      const res = await handle(request('sign_event', [signEventJson(1)]));
      expect(res).toEqual({ id: 'req-1', error: 'Connection revoked' });
      expect(signEvent).not.toHaveBeenCalled();
    });
  });

  describe('signer binding (M1)', () => {
    it('resolves the connection scoped to the signer pubkey the request was addressed to', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event', kind: 1 }]) as never,
      );
      await handle(request('sign_event', [signEventJson(1)]));
      // The relay #p tag / listener key is passed through so a request for signer A cannot be served
      // by a connection bound to signer B.
      expect(connections.findByClientAndSigner).toHaveBeenCalledWith(CLIENT, SIGNER);
    });
  });

  describe('default-deny permission model', () => {
    it('denies sign_event when the connection has NO permissions (not fail-open)', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      const res = await handle(request('sign_event', [signEventJson(1)]));
      expect(res.error).toBe('Permission denied for sign_event kind:1');
      expect(res.result).toBeUndefined();
      expect(signEvent).not.toHaveBeenCalled();
    });

    it('denies nip44_decrypt with no permissions (no blanket decryption oracle)', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      const res = await handle(request('nip44_decrypt', ['third-party-pubkey', 'ciphertext']));
      expect(res.error).toBe('Permission denied for nip44_decrypt');
      expect(nip44Decrypt).not.toHaveBeenCalled();
    });

    it('denies nip04_decrypt with no permissions', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      const res = await handle(request('nip04_decrypt', ['third-party-pubkey', 'ciphertext']));
      expect(res.error).toBe('Permission denied for nip04_decrypt');
      expect(nip04Decrypt).not.toHaveBeenCalled();
    });
  });

  describe('permission enforcement', () => {
    it('allows sign_event for a kind explicitly permitted', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event', kind: 1 }]) as never,
      );
      const res = await handle(request('sign_event', [signEventJson(1)]));
      expect(res.error).toBeUndefined();
      expect(res.result).toBe('{"sig":"deadbeef"}');
      expect(signEvent).toHaveBeenCalledWith(signEventJson(1), 'nsec-hex');
    });

    it('denies sign_event for a kind that is not permitted', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event', kind: 1 }]) as never,
      );
      const res = await handle(request('sign_event', [signEventJson(2)]));
      expect(res.error).toBe('Permission denied for sign_event kind:2');
      expect(signEvent).not.toHaveBeenCalled();
    });

    it('a method-level sign_event permission (no kind) allows any kind', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event' }]) as never,
      );
      const res = await handle(request('sign_event', [signEventJson(30023)]));
      expect(res.error).toBeUndefined();
      expect(signEvent).toHaveBeenCalledTimes(1);
    });

    it('allows nip44_decrypt when explicitly permitted', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'nip44_decrypt' }]) as never,
      );
      const res = await handle(request('nip44_decrypt', ['third-party-pubkey', 'ciphertext']));
      expect(res.error).toBeUndefined();
      expect(res.result).toBe('dec44');
      expect(nip44Decrypt).toHaveBeenCalledWith('ciphertext', 'third-party-pubkey', 'nsec-hex');
    });
  });

  describe('unguarded informational methods', () => {
    it('responds to ping without requiring a permission', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      const res = await handle(request('ping'));
      expect(res.result).toBe('pong');
      expect(res.error).toBeUndefined();
    });

    it('returns get_public_key without requiring a permission', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      const res = await handle(request('get_public_key'));
      expect(res.result).toBe('signer-pubkey-hex');
      expect(res.error).toBeUndefined();
    });
  });

  describe('logout', () => {
    it('ends the connection, then what it was waiting for, and answers ack', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      const res = await handle(request('logout'));
      expect(res).toEqual({ id: 'req-1', result: 'ack', error: undefined });
      expect(connections.logOutConnection).toHaveBeenCalledWith('conn-1');
      expect(approvals.cancelForConnection).toHaveBeenCalledWith('conn-1');
      // Ended first: a held request that is answered now is judged afresh, and must find it ended.
      expect(vi.mocked(connections.logOutConnection!).mock.invocationCallOrder[0]!).toBeLessThan(
        approvals.cancelForConnection.mock.invocationCallOrder[0]!,
      );
    });

    it('needs no permission, is never held, and leaves its line in the log', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([], 'ACTIVE', undefined, 'ASK') as never,
      );
      await handle(request('logout'));
      expect(approvals.open).not.toHaveBeenCalled();
      expect(connections.requestPermissions).not.toHaveBeenCalled();
      expect(loggingService.logSigningAction).toHaveBeenCalledWith(
        expect.objectContaining({ connectionId: 'conn-1', method: 'logout', result: 'APPROVED' }),
      );
      expect(eventsService.publishUserActivity).toHaveBeenCalledWith('user-1');
    });

    it('ends only the connection of the key that signed the request, whatever it names', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      await handle(request('logout', ['conn-2', 'another-client-pubkey']));
      expect(connections.findByClientAndSigner).toHaveBeenCalledWith(CLIENT, SIGNER);
      expect(connections.logOutConnection).toHaveBeenCalledTimes(1);
      expect(connections.logOutConnection).toHaveBeenCalledWith('conn-1');
      expect(approvals.cancelForConnection).toHaveBeenCalledTimes(1);
      expect(approvals.cancelForConnection).toHaveBeenCalledWith('conn-1');
    });

    it('an unknown client (one that already logged out, too) ends nothing', async () => {
      const res = await handle(request('logout'));
      expect(res).toEqual({ id: 'req-1', error: 'Unknown client' });
      expect(connections.logOutConnection).not.toHaveBeenCalled();
      expect(approvals.cancelForConnection).not.toHaveBeenCalled();
    });

    it('never says ack when the connection could not be ended', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      vi.mocked(connections.logOutConnection!).mockRejectedValue(new Error('database is down'));
      const res = await handle(request('logout'));
      expect(res.result).toBeUndefined();
      expect(res.error).toBe('database is down');
      expect(approvals.cancelForConnection).not.toHaveBeenCalled();
    });
  });

  describe('switch_relays', () => {
    const BASE = ['wss://base-one.example.com', 'wss://base-two.example.com'];

    function connectionWithRelays(relays: string[]) {
      return { ...makeConnection([]), relays };
    }

    it("answers a bunker:// session (no stored relays) with the owner's relay set", async () => {
      const lookup = vi.fn().mockResolvedValue(BASE);
      handler.setBaseRelayLookup(lookup);
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        connectionWithRelays([]) as never,
      );
      const res = await handle(request('switch_relays'));
      expect(lookup).toHaveBeenCalledWith('user-1');
      expect(res.error).toBeUndefined();
      expect(JSON.parse(res.result!)).toEqual(BASE);
    });

    it("answers a session with its own relays with those plus the owner's, once each", async () => {
      handler.setBaseRelayLookup(vi.fn().mockResolvedValue(BASE));
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        connectionWithRelays(['wss://relay.example.com', BASE[1]]) as never,
      );
      const res = await handle(request('switch_relays'));
      expect(JSON.parse(res.result!)).toEqual(['wss://relay.example.com', BASE[1], BASE[0]]);
    });

    it('never hands a client an unsafe relay URL', async () => {
      handler.setBaseRelayLookup(
        vi.fn().mockResolvedValue(['ws://plain.example.com', 'wss://127.0.0.1', BASE[0]]),
      );
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        connectionWithRelays(['wss://localhost']) as never,
      );
      const res = await handle(request('switch_relays'));
      expect(JSON.parse(res.result!)).toEqual([BASE[0]]);
    });

    it('answers null when there is no relay to offer', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        connectionWithRelays([]) as never,
      );
      const res = await handle(request('switch_relays'));
      expect(res.result).toBe('null');
      expect(res.error).toBeUndefined();
    });
  });

  describe('connect handshake', () => {
    it('activates a PENDING connection and echoes the secret the client presented', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([], 'PENDING', 'the-secret') as never,
      );
      const res = await handle(request('connect', [SIGNER, 'the-secret']));
      expect(connections.updateConnectionStatus).toHaveBeenCalledWith('conn-1', 'ACTIVE');
      expect(res.result).toBe('the-secret');
    });

    it('first bunker:// pairing consumes the pending secret and echoes it', async () => {
      const lookup = vi
        .fn()
        .mockReturnValue({ userId: 'user-1', nsecKeyId: 'key-1', name: 'New App' });
      handler.setPendingSecretLookup(lookup);
      vi.mocked(connections.findByClientAndSigner!)
        .mockResolvedValueOnce(null as never)
        .mockResolvedValueOnce(makeConnection([], 'PENDING', 'pairing-secret') as never);
      const res = await handle(request('connect', [SIGNER, 'pairing-secret']));
      expect(lookup).toHaveBeenCalledWith(SIGNER, 'pairing-secret');
      expect(connections.createConnection).toHaveBeenCalledWith(
        'user-1',
        'key-1',
        CLIENT,
        expect.objectContaining({ secret: 'pairing-secret' }),
        undefined,
      );
      expect(connections.updateConnectionStatus).toHaveBeenCalledWith('conn-1', 'ACTIVE');
      expect(res).toEqual({ id: 'req-1', result: 'pairing-secret', error: undefined });
    });

    // A bound client re-connecting without its (single-use, already consumed) secret is what a
    // rust-nostr nostr-connect client sends on every restored session (e.g. ngit 3.x). It accepts
    // only "ack" or the secret it sent, so answering with the stored secret made it abort.
    it('answers "ack", not the stored secret, on a re-connect without a secret', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([], 'ACTIVE', 'the-secret') as never,
      );
      const cases: string[][] = [[SIGNER], [SIGNER, '']];
      for (const params of cases) {
        const res = await handle(request('connect', params));
        expect(res.result).toBe('ack');
        expect(res.error).toBeUndefined();
        expect(JSON.stringify(res)).not.toContain('the-secret');
      }
      expect(connections.updateConnectionStatus).not.toHaveBeenCalled();
    });

    it('answers "ack" when a different secret is presented', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([], 'ACTIVE', 'the-secret') as never,
      );
      const res = await handle(request('connect', [SIGNER, 'some-other-secret']));
      expect(res.result).toBe('ack');
      expect(JSON.stringify(res)).not.toContain('the-secret');
    });

    it('answers "ack" when the connection has no stored secret', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([], 'ACTIVE') as never,
      );
      expect((await handle(request('connect', [SIGNER]))).result).toBe('ack');
      expect((await handle(request('connect', [SIGNER, 'anything']))).result).toBe('ack');
    });

    it('records client-requested permissions as PENDING (not granted) on connect', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([], 'PENDING') as never,
      );
      await handle(request('connect', ['', '', 'sign_event:1,nip44_decrypt']));
      // Requested, not granted: recorded for operator approval, never applied directly.
      expect(connections.requestPermissions).toHaveBeenCalledWith('conn-1', [
        { method: 'sign_event', kind: 1 },
        { method: 'nip44_decrypt', kind: undefined },
      ]);
      expect(connections.setPermissions).not.toHaveBeenCalled();
    });
  });

  describe('pending permissions do not grant access', () => {
    it('denies a capability that is only PENDING (allowed=false), even if requested on connect', async () => {
      // A pending nip44_decrypt (operator has not approved it) must not authorize decryption.
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'nip44_decrypt', allowed: false }]) as never,
      );
      const res = await handle(request('nip44_decrypt', ['third-party-pubkey', 'ciphertext']));
      expect(res.error).toBe('Permission denied for nip44_decrypt');
      expect(nip44Decrypt).not.toHaveBeenCalled();
    });

    it('allows the same capability once it has been approved (allowed=true)', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'nip44_decrypt', allowed: true }]) as never,
      );
      const res = await handle(request('nip44_decrypt', ['third-party-pubkey', 'ciphertext']));
      expect(res.error).toBeUndefined();
      expect(nip44Decrypt).toHaveBeenCalledTimes(1);
    });
  });

  describe('denied gated requests surface as pending', () => {
    it('records a denied sign_event kind as a PENDING permission request for operator approval', async () => {
      // Granted only kind 1; the client signs kind 30078 (app data) which is not permitted.
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event', kind: 1 }]) as never,
      );
      const res = await handle(request('sign_event', [signEventJson(30078)]));
      expect(res.error).toBe('Permission denied for sign_event kind:30078');
      expect(connections.requestPermissions).toHaveBeenCalledWith('conn-1', [
        { method: 'sign_event', kind: 30078 },
      ]);
    });

    it('records a denied nip44_decrypt as a PENDING (method-level) request', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      await handle(request('nip44_decrypt', ['third-party-pubkey', 'ciphertext']));
      expect(connections.requestPermissions).toHaveBeenCalledWith('conn-1', [
        { method: 'nip44_decrypt' },
      ]);
    });

    it('does NOT record a pending request when the capability is already permitted', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event', kind: 1 }]) as never,
      );
      await handle(request('sign_event', [signEventJson(1)]));
      expect(connections.requestPermissions).not.toHaveBeenCalled();
    });
  });

  describe('audit logging', () => {
    it('logs an approved signing action and publishes activity', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event', kind: 1 }]) as never,
      );
      await handle(request('sign_event', [signEventJson(1)]));
      expect(connections.touchActivity).toHaveBeenCalledWith('conn-1');
      expect(loggingService.logSigningAction).toHaveBeenCalledWith(
        expect.objectContaining({
          connectionId: 'conn-1',
          userId: 'user-1',
          method: 'sign_event',
          eventKind: 1,
          result: 'APPROVED',
        }),
      );
      expect(eventsService.publishUserActivity).toHaveBeenCalledWith('user-1');
    });

    it('logs a permission refusal as DENIED, not as an ERROR', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(makeConnection([]) as never);
      await handle(request('sign_event', [signEventJson(1)]));
      expect(loggingService.logSigningAction).toHaveBeenCalledWith(
        expect.objectContaining({
          method: 'sign_event',
          result: 'DENIED',
          errorMessage: 'Permission denied for sign_event kind:1',
        }),
      );
    });

    it('still logs a failure that is not a refusal as an ERROR', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'nip44_encrypt' }]) as never,
      );
      await handle(request('nip44_encrypt', ['only-one-param']));
      expect(loggingService.logSigningAction).toHaveBeenCalledWith(
        expect.objectContaining({ method: 'nip44_encrypt', result: 'ERROR' }),
      );
    });
  });

  describe('malformed sign_event kinds', () => {
    it.each([
      ['no kind at all', JSON.stringify({ content: 'x', tags: [] })],
      ['a string kind', JSON.stringify({ kind: '1', content: 'x', tags: [] })],
      ['a negative kind', JSON.stringify({ kind: -1, content: 'x', tags: [] })],
      ['a fractional kind', JSON.stringify({ kind: 1.5, content: 'x', tags: [] })],
      ['a kind above 65535', JSON.stringify({ kind: 65536, content: 'x', tags: [] })],
      ['a kind beyond the database integer', JSON.stringify({ kind: 3e9, content: 'x', tags: [] })],
    ])('refuses %s without filing a method-level permission request', async (_name, eventJson) => {
      // A pending sign_event row without a kind means "every kind": approving it would grant all.
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([], 'ACTIVE', undefined, 'ASK') as never,
      );
      const res = await handle(request('sign_event', [eventJson]));
      expect(res.error).toBe('Invalid event: kind must be a whole number from 0 to 65535');
      expect(res.hold).toBeUndefined();
      expect(connections.requestPermissions).not.toHaveBeenCalled();
      expect(approvals.open).not.toHaveBeenCalled();
      expect(signEvent).not.toHaveBeenCalled();
    });
  });

  describe('kind range', () => {
    it('signs nothing for a kind outside 0..65535 even under a wildcard grant, so every signature has an audit row', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event' }]) as never,
      );
      const res = await handle(request('sign_event', [signEventJson(3_000_000_000)]));
      expect(res.error).toBe('Invalid event: kind must be a whole number from 0 to 65535');
      expect(signEvent).not.toHaveBeenCalled();
    });

    it('signs kind 65535, the last one there is', async () => {
      vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
        makeConnection([{ method: 'sign_event' }]) as never,
      );
      const res = await handle(request('sign_event', [signEventJson(65535)]));
      expect(res.error).toBeUndefined();
      expect(signEvent).toHaveBeenCalled();
    });
  });

  describe('hold and ask (approvalMode ASK)', () => {
    const LOGIN_KIND = 27235;
    const loginEvent = JSON.stringify({
      kind: LOGIN_KIND,
      content: 'https://app.example/login',
      tags: [
        ['u', 'https://app.example/login'],
        ['method', 'POST'],
      ],
    });
    const DENIED_TEXT = `Permission denied for sign_event kind:${LOGIN_KIND}`;

    const asking = (perms: Perm[] = [], mode: 'DENY' | 'ASK' = 'ASK') =>
      vi
        .mocked(connections.findByClientAndSigner!)
        .mockResolvedValue(makeConnection(perms, 'ACTIVE', undefined, mode) as never);

    const aHold = (): HeldRequest => ({ token: 'tok-1', decision: new Promise(() => undefined) });

    it('never holds on a DENY connection: the request is refused at once, as before', async () => {
      asking([], 'DENY');
      const res = await handle(request('sign_event', [loginEvent]));
      expect(res).toEqual({ id: 'req-1', result: undefined, error: DENIED_TEXT });
      expect(approvals.open).not.toHaveBeenCalled();
    });

    it('holds a refused request instead of answering it, and tells the service how', async () => {
      asking();
      const hold = aHold();
      approvals.open.mockReturnValue(hold);

      const res = await handle(request('sign_event', [loginEvent]));

      expect(res).toEqual({ id: 'req-1', hold });
      expect(res.error).toBeUndefined();
      expect(res.result).toBeUndefined();
      expect(approvals.open).toHaveBeenCalledWith({
        userId: 'user-1',
        connectionId: 'conn-1',
        connectionName: 'Test App',
        clientPubkey: CLIENT,
        requestId: 'req-1',
        fingerprint: expect.stringMatching(/^[0-9a-f]{64}$/),
        permission: { method: 'sign_event', kind: LOGIN_KIND },
        preview: {
          kind: LOGIN_KIND,
          content: 'https://app.example/login',
          contentTruncated: false,
          contentLength: 25,
          tagCount: 2,
          // Values, not just names: kind 27235 is told apart by the URL it signs for.
          tags: [
            { name: 'u', values: ['https://app.example/login'] },
            { name: 'method', values: ['POST'] },
          ],
          httpAuth: { host: 'app.example', path: '/login', method: 'POST', urlLength: 25 },
        },
      });
      // Nothing is signed, and nothing is logged until the request is answered.
      expect(signEvent).not.toHaveBeenCalled();
      expect(loggingService.logSigningAction).not.toHaveBeenCalled();
    });

    it('still files the pending permission row, so the existing approvals list keeps working', async () => {
      asking();
      approvals.open.mockReturnValue(aHold());
      await handle(request('sign_event', [loginEvent]));
      expect(connections.requestPermissions).toHaveBeenCalledWith('conn-1', [
        { method: 'sign_event', kind: LOGIN_KIND },
      ]);
    });

    it('holds a refused decrypt as a method-level request, showing the peer and the ciphertext length', async () => {
      asking();
      approvals.open.mockReturnValue(aHold());
      const res = await handle(request('nip44_decrypt', [PEER, 'ciphertext']));
      expect(res.hold).toBeDefined();
      expect(approvals.open).toHaveBeenCalledWith(
        expect.objectContaining({
          permission: { method: 'nip44_decrypt' },
          preview: { peer: PEER, peerNpub: nip19.npubEncode(PEER), ciphertextLength: 10 },
        }),
      );
    });

    it('holds a refused encrypt, showing the peer and what would be encrypted', async () => {
      asking();
      approvals.open.mockReturnValue(aHold());
      await handle(request('nip04_encrypt', [PEER, 'meet at noon']));
      expect(approvals.open).toHaveBeenCalledWith(
        expect.objectContaining({
          permission: { method: 'nip04_encrypt' },
          preview: {
            peer: PEER,
            peerNpub: nip19.npubEncode(PEER),
            content: 'meet at noon',
            contentTruncated: false,
            contentLength: 12,
          },
        }),
      );
    });

    describe('a request that could not be judged or answered is not held', () => {
      const SHOWN_MAX = 2048;
      const loginTo = (u: string) =>
        JSON.stringify({
          kind: LOGIN_KIND,
          content: '',
          tags: [
            ['u', u],
            ['method', 'GET'],
          ],
        });

      it.each([
        ['nip44_decrypt', 'a peer that is not a public key', ['third-party-pubkey', 'ciphertext']],
        ['nip04_decrypt', 'no payload', [PEER]],
        ['nip44_encrypt', 'an empty payload', [PEER, '']],
        ['nip04_encrypt', 'a huge payload', [PEER, 'x'.repeat(200_000)]],
        ['nip44_decrypt', 'no params at all', []],
      ])('%s with %s is refused at once, the ordinary way', async (method, _why, params) => {
        asking();
        const res = await handle(request(method, params));
        expect(res.hold).toBeUndefined();
        expect(res.error).toBe(`Permission denied for ${method}`);
        expect(approvals.open).not.toHaveBeenCalled();
        // The refusal is logged and filed like any other.
        expect(connections.requestPermissions).toHaveBeenCalledWith('conn-1', [{ method }]);
        expect(loggingService.logSigningAction).toHaveBeenCalledWith(
          expect.objectContaining({ result: 'DENIED' }),
        );
      });

      it('a login whose URL is longer than can be shown is refused at once', async () => {
        asking();
        const u = `https://shop.example/${'a'.repeat(SHOWN_MAX)}&confirm=delete`;
        const res = await handle(request('sign_event', [loginTo(u)]));
        expect(res).toEqual({ id: 'req-1', result: undefined, error: DENIED_TEXT });
        expect(approvals.open).not.toHaveBeenCalled();
      });

      it('a login whose URL is shown in full is held', async () => {
        asking();
        approvals.open.mockReturnValue(aHold());
        const u = `https://shop.example/${'a'.repeat(SHOWN_MAX - 30)}`;
        const res = await handle(request('sign_event', [loginTo(u)]));
        expect(res.hold).toBeDefined();
      });
    });

    it('asks the same thing twice under one id with the same fingerprint, and another thing under a different one', async () => {
      asking();
      approvals.open.mockReturnValue(aHold());
      await handle(request('sign_event', [loginEvent]));
      await handle(request('sign_event', [loginEvent]));
      await handle(request('sign_event', [signEventJson(1)]));
      const prints = approvals.open.mock.calls.map(
        ([arg]) => (arg as { fingerprint: string }).fingerprint,
      );
      expect(prints[0]).toBe(prints[1]);
      expect(prints[2]).not.toBe(prints[0]);
    });

    it('without a PUBLIC_BASE_URL nothing is held: the client could never be told where to approve, so it is refused at once', async () => {
      approvals.canAsk = false;
      asking();
      const res = await handle(request('sign_event', [loginEvent]));
      expect(res).toEqual({ id: 'req-1', result: undefined, error: DENIED_TEXT });
      expect(approvals.open).not.toHaveBeenCalled();
      expect(loggingService.logSigningAction).toHaveBeenCalledWith(
        expect.objectContaining({ result: 'DENIED' }),
      );
    });

    it('a request the caller says may not be held (made before this process started) is refused at once', async () => {
      asking();
      const res = await handle(request('sign_event', [loginEvent]), undefined, false);
      expect(res).toEqual({ id: 'req-1', result: undefined, error: DENIED_TEXT });
      expect(approvals.open).not.toHaveBeenCalled();
    });

    it('does not hold a request the connection may already make', async () => {
      asking([{ method: 'sign_event', kind: LOGIN_KIND }]);
      const res = await handle(request('sign_event', [loginEvent]));
      expect(res.hold).toBeUndefined();
      expect(res.result).toBe('{"sig":"deadbeef"}');
      expect(approvals.open).not.toHaveBeenCalled();
    });

    it('does not hold the always-available methods', async () => {
      asking();
      const res = await handle(request('ping'));
      expect(res).toEqual({ id: 'req-1', result: 'pong', error: undefined });
      expect(approvals.open).not.toHaveBeenCalled();
    });

    it('does not count a PENDING row as a grant', async () => {
      asking([{ method: 'sign_event', kind: LOGIN_KIND, allowed: false }]);
      approvals.open.mockReturnValue(aHold());
      const res = await handle(request('sign_event', [loginEvent]));
      expect(res.hold).toBeDefined();
      expect(signEvent).not.toHaveBeenCalled();
    });

    it('refuses with the ordinary text when no hold can be opened (caps reached)', async () => {
      asking();
      approvals.open.mockReturnValue(undefined);
      const res = await handle(request('sign_event', [loginEvent]));
      expect(res).toEqual({ id: 'req-1', result: undefined, error: DENIED_TEXT });
      expect(loggingService.logSigningAction).toHaveBeenCalledWith(
        expect.objectContaining({ result: 'DENIED' }),
      );
    });

    describe('when the hold ends', () => {
      it('approve once: signs this request and grants nothing', async () => {
        asking(); // the connection still holds no permission for kind 27235
        const res = await handle(request('sign_event', [loginEvent]), 'approved_once');
        expect(res).toEqual({ id: 'req-1', result: '{"sig":"deadbeef"}', error: undefined });
        expect(signEvent).toHaveBeenCalledWith(loginEvent, 'nsec-hex');
        expect(connections.setPermissions).not.toHaveBeenCalled();
        expect(connections.requestPermissions).not.toHaveBeenCalled();
        expect(approvals.open).not.toHaveBeenCalled();
        expect(loggingService.logSigningAction).toHaveBeenCalledWith(
          expect.objectContaining({
            result: 'APPROVED',
            eventKind: LOGIN_KIND,
            metadata: { approval: 'approved_once' },
          }),
        );
      });

      it('approve once covers the held request only: the next one is held again', async () => {
        asking();
        await handle(request('sign_event', [loginEvent]), 'approved_once');
        approvals.open.mockReturnValue(aHold());
        const next = await handle(request('sign_event', [loginEvent], 'req-2'));
        expect(next.hold).toBeDefined();
      });

      it('always allow: signs because the grant is now stored', async () => {
        // The approvals API granted the permission before settling the hold.
        asking([{ method: 'sign_event', kind: LOGIN_KIND }]);
        const res = await handle(request('sign_event', [loginEvent]), 'approved_always');
        expect(res.result).toBe('{"sig":"deadbeef"}');
        expect(loggingService.logSigningAction).toHaveBeenCalledWith(
          expect.objectContaining({
            result: 'APPROVED',
            metadata: { approval: 'approved_always' },
          }),
        );
      });

      it('always allow without a stored grant is a refusal, never a second hold', async () => {
        asking(); // e.g. the grant failed or the permission was removed in the meantime
        const res = await handle(request('sign_event', [loginEvent]), 'approved_always');
        expect(res.error).toBe(DENIED_TEXT);
        expect(res.hold).toBeUndefined();
        expect(signEvent).not.toHaveBeenCalled();
        expect(approvals.open).not.toHaveBeenCalled();
      });

      it.each(['denied', 'expired', 'cancelled'] as const)(
        '%s: the unchanged permission text, logged as DENIED, nothing filed or held again',
        async (outcome) => {
          asking();
          const res = await handle(request('sign_event', [loginEvent]), outcome);
          // Byte for byte: BIES (signerError.js) matches this text.
          expect(res).toEqual({ id: 'req-1', result: undefined, error: DENIED_TEXT });
          expect(signEvent).not.toHaveBeenCalled();
          expect(connections.requestPermissions).not.toHaveBeenCalled();
          expect(approvals.open).not.toHaveBeenCalled();
          expect(loggingService.logSigningAction).toHaveBeenCalledWith(
            expect.objectContaining({
              result: 'DENIED',
              errorMessage: DENIED_TEXT,
              metadata: { approval: outcome },
            }),
          );
        },
      );

      it.each(['denied', 'expired'] as const)(
        '%s is final: a grant that appeared in the meantime does not make the request sign',
        async (outcome) => {
          asking([{ method: 'sign_event', kind: LOGIN_KIND }]);
          const res = await handle(request('sign_event', [loginEvent]), outcome);
          expect(res.error).toBe(DENIED_TEXT);
          expect(signEvent).not.toHaveBeenCalled();
          expect(loggingService.logSigningAction).toHaveBeenCalledWith(
            expect.objectContaining({ result: 'DENIED', metadata: { approval: outcome } }),
          );
        },
      );

      it('a connection revoked while the request was held signs nothing, even if approved', async () => {
        // findByClientAndSigner serves only ACTIVE/PENDING connections, so a revoked one is gone.
        vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(null as never);
        const res = await handle(request('sign_event', [loginEvent]), 'approved_once');
        expect(res.error).toBe('Unknown client');
        expect(signEvent).not.toHaveBeenCalled();
      });

      it('a connection that reads REVOKED when re-checked signs nothing', async () => {
        vi.mocked(connections.findByClientAndSigner!).mockResolvedValue(
          makeConnection([], 'REVOKED', undefined, 'ASK') as never,
        );
        const res = await handle(request('sign_event', [loginEvent]), 'approved_once');
        expect(res.error).toBe('Connection revoked');
        expect(signEvent).not.toHaveBeenCalled();
      });

      it('answers under the id the client sent', async () => {
        asking();
        const res = await handle(request('sign_event', [loginEvent], 'abc-123'), 'approved_once');
        expect(res.id).toBe('abc-123');
      });
    });
  });
});
