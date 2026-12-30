import { createHash } from 'node:crypto';
import { Injectable, Logger } from '@nestjs/common';
import { ConnectionsService } from '../connections/connections.service.js';
import { LoggingService } from '../logging/logging.service.js';
import { EventsService } from '../events/events.service.js';
import { EncryptionService } from '../common/crypto/encryption.service.js';
import {
  ApprovalService,
  holdBlocker,
  previewRequest,
  type ApprovalOutcome,
  type HeldRequest,
} from './approval.service.js';
import {
  checkPermission,
  isGatedMethod,
  MAX_EVENT_KIND,
  parsePermissionList,
  SafeRelayUrlSchema,
  type ApprovalMode,
  type PermissionDescriptor,
  type Nip46Request,
  type Nip46Response,
} from '@bunker46/shared-types';

/** Resolved pending bunker:// secret: who/which key to bind, plus the operator's chosen permission seed. */
type PendingSecretResult = {
  userId: string;
  nsecKeyId: string;
  name: string;
  permissions?: PermissionDescriptor[];
  approvalMode?: ApprovalMode;
};

/**
 * The handler's answer. Usually a plain NIP-46 response. For a gated request on an `ASK` connection
 * it carries `hold` instead of a result or an error: the request is waiting for the operator, the
 * caller decides what to tell the client meanwhile, and calls the handler again with the decision.
 * `hold` is never part of what goes on the wire.
 */
export type RpcReply = Nip46Response & { hold?: HeldRequest };

/** A usable event kind: a whole number from 0 to 65535 (so it is also one the database can store). */
const isEventKind = (kind: unknown): kind is number =>
  typeof kind === 'number' && Number.isInteger(kind) && kind >= 0 && kind <= MAX_EVENT_KIND;

/** What a request asks, as a hash: two events carry the same request only when this is equal. */
const fingerprintOf = (request: Nip46Request) =>
  createHash('sha256')
    .update(JSON.stringify([request.method, request.params]))
    .digest('hex');

/** The permission a request needs, or undefined for a method that is not gated (or a bad event). */
function requiredPermission(request: Nip46Request): PermissionDescriptor | undefined {
  if (!isGatedMethod(request.method)) return undefined;
  if (request.method !== 'sign_event') return { method: request.method };
  try {
    const kind = (JSON.parse(request.params[0] ?? '') as { kind?: unknown }).kind;
    return isEventKind(kind) ? { method: 'sign_event', kind } : undefined;
  } catch {
    return undefined;
  }
}

@Injectable()
export class BunkerRpcHandler {
  private readonly logger = new Logger(BunkerRpcHandler.name);

  private pendingSecretLookup?: (
    signerPubkey: string,
    secret: string,
  ) => PendingSecretResult | undefined;

  /** The owner's relay set (relay_configs, else the defaults), as the listeners resolve it. */
  private baseRelayLookup?: (userId: string) => Promise<string[]>;

  constructor(
    private readonly connections: ConnectionsService,
    private readonly loggingService: LoggingService,
    private readonly eventsService: EventsService,
    private readonly encryption: EncryptionService,
    private readonly approvals: ApprovalService,
  ) {}

  setPendingSecretLookup(
    fn: (signerPubkey: string, secret: string) => PendingSecretResult | undefined,
  ) {
    this.pendingSecretLookup = fn;
  }

  setBaseRelayLookup(fn: (userId: string) => Promise<string[]>) {
    this.baseRelayLookup = fn;
  }

  async handleRequest(
    clientPubkey: string,
    signerPubkey: string,
    request: Nip46Request,
    signEvent: (eventJson: string, nsecHex: string) => Promise<string>,
    nip04Encrypt: (plaintext: string, thirdPartyPubkey: string, nsecHex: string) => Promise<string>,
    nip04Decrypt: (
      ciphertext: string,
      thirdPartyPubkey: string,
      nsecHex: string,
    ) => Promise<string>,
    nip44Encrypt: (plaintext: string, thirdPartyPubkey: string, nsecHex: string) => Promise<string>,
    nip44Decrypt: (
      ciphertext: string,
      thirdPartyPubkey: string,
      nsecHex: string,
    ) => Promise<string>,
    getPublicKeyFromNsec: (nsecHex: string) => string,
    /**
     * Set when the caller answers a request it held for the operator: how the hold ended. The
     * request is then handled again from scratch (connection and permissions are loaded afresh, so a
     * connection revoked or edited during the wait is honoured), a one-time approval lifts the
     * permission check for this request only, and a refusal is not held (or filed) a second time.
     * A refusal (`denied`, `expired`) is final: it does not look at grants made meanwhile.
     */
    resolution?: ApprovalOutcome,
    /**
     * False when the caller knows this request must not be held (it was made before this process
     * started, so its client has long been answered or timed out): it is refused at once.
     */
    holdAllowed = true,
  ): Promise<RpcReply> {
    const start = Date.now();
    let connection = await this.connections.findByClientAndSigner(clientPubkey, signerPubkey);

    if (!connection && request.method === 'connect') {
      connection = await this.handleNewConnect(clientPubkey, signerPubkey, request);
    }

    if (!connection) {
      this.logger.warn(
        `Rejected ${request.method} from unknown client ${clientPubkey.slice(0, 12)}...`,
      );
      return { id: request.id, error: 'Unknown client' };
    }

    if (connection.status === 'REVOKED') {
      return { id: request.id, error: 'Connection revoked' };
    }

    // Only GRANTED permissions (allowed = true) are enforced. Pending requests (allowed = false),
    // recorded when a client asks for capabilities on connect, grant nothing until the operator
    // approves them in the dashboard — so a client can never self-escalate.
    // A denial or a timeout is the operator's last word on THIS request: nothing granted since (in
    // another tab, say) turns it into a signature, so no grant is consulted at all.
    const refused = resolution === 'denied' || resolution === 'expired';
    const permissions: PermissionDescriptor[] = refused
      ? []
      : connection.permissions
          .filter((p) => p.allowed)
          .map((p) => ({
            method: p.method as PermissionDescriptor['method'],
            kind: p.kind ?? undefined,
          }));

    // "Approve once": the operator allowed THIS request. Applied to the in-memory list only, never
    // stored, and only for the permission this very request needs.
    if (resolution === 'approved_once') {
      const required = requiredPermission(request);
      if (required) permissions.push(required);
    }

    const nsecHex = this.encryption.decryptFor('nsec', connection.nsecKey.encryptedNsec);

    let result: string | undefined;
    let error: string | undefined;
    let eventKind: number | undefined;
    // A gated method denied for want of permission is captured here and, after the request is
    // handled, recorded as a PENDING permission request the operator can approve in the dashboard.
    let deniedPermission: PermissionDescriptor | undefined;

    try {
      switch (request.method) {
        case 'connect': {
          if (connection.status === 'PENDING') {
            await this.connections.updateConnectionStatus(connection.id, 'ACTIVE');
            this.logger.log(
              `Connection ${connection.id} activated for ${clientPubkey.slice(0, 12)}...`,
            );
          }

          // Per NIP-46 a client may declare the capabilities it needs in the connect request's perms
          // param. These are a REQUEST, not a grant: we record them as PENDING for the operator to
          // approve in the dashboard (interactive approval). They grant nothing until approved, so a
          // client can never self-escalate — only the seeded/operator-granted permissions are enforced.
          // Already-granted (or already-pending) method/kinds are skipped, so re-connects are idempotent.
          const connectPerms = request.params[2];
          if (connectPerms) {
            try {
              const parsed = parsePermissionList(connectPerms);
              if (parsed.length > 0) {
                await this.connections.requestPermissions(connection.id, parsed);
                this.logger.log(
                  `Recorded ${parsed.length} pending permission request(s) from connect for ${clientPubkey.slice(0, 12)}...: ${connectPerms}`,
                );
              }
            } catch {
              this.logger.warn(`Failed to parse perms from connect: ${connectPerms}`);
            }
          }

          // NIP-46: `connect` returns "ack" OR <required-secret-value>. Echo the secret only when
          // this request presented it and it matches the one the connection was established with
          // (the first bunker:// pairing, or a client that re-sends it); otherwise reply "ack".
          // The bunker:// secret is single-use, so a client that keeps its keypair re-connects
          // without it. Clients that accept only "ack" or the secret they sent (rust-nostr
          // nostr-connect, e.g. ngit 3.x) rejected the stored secret and never sent sign_event.
          const presentedSecret = request.params[1];
          const secretCheck = this.connections.verifyConnectionSecret(
            connection.secret,
            presentedSecret,
          );
          if (secretCheck.matched) {
            result = presentedSecret as string;
            // Legacy rows stored the secret in plaintext: upgrade to the HMAC form now.
            if (secretCheck.upgraded) {
              this.connections
                .upgradeConnectionSecret(connection.id, presentedSecret as string)
                .catch((err) =>
                  this.logger.warn(`Could not upgrade connection secret hash: ${err}`),
                );
            }
          } else {
            result = 'ack';
          }
          break;
        }

        case 'ping': {
          result = 'pong';
          break;
        }

        case 'get_public_key': {
          result = getPublicKeyFromNsec(nsecHex);
          break;
        }

        case 'sign_event': {
          const eventJson = request.params[0];
          if (!eventJson) {
            error = 'Missing event parameter';
            break;
          }
          const parsed = JSON.parse(eventJson);
          // A permission request is for one kind. An event without a usable kind must not be filed
          // as a method-level request, which approving would turn into a grant for every kind. A kind
          // is 16 bits (NIP-01); anything larger is also one the audit log could not store.
          if (!isEventKind(parsed?.kind)) {
            error = 'Invalid event: kind must be a whole number from 0 to 65535';
            break;
          }
          eventKind = parsed.kind;

          this.logger.log(
            `sign_event kind:${eventKind} from ${clientPubkey.slice(0, 12)}... (conn: ${connection.name})`,
          );

          // Default-deny: every capability method (sign_event, nip04/nip44 encrypt/decrypt) requires
          // an explicit matching permission. A connection with no stored permissions can perform none
          // of them — unlike the previous fail-open behaviour where an empty set allowed everything.
          if (!checkPermission(permissions, { method: 'sign_event', kind: eventKind })) {
            error = `Permission denied for sign_event kind:${eventKind}`;
            deniedPermission = { method: 'sign_event', kind: eventKind };
            break;
          }

          result = await signEvent(eventJson, nsecHex);
          break;
        }

        case 'nip04_encrypt': {
          if (!checkPermission(permissions, { method: 'nip04_encrypt' })) {
            error = 'Permission denied for nip04_encrypt';
            deniedPermission = { method: 'nip04_encrypt' };
            break;
          }
          const [tp04e, pt04] = request.params;
          if (!tp04e || !pt04) {
            error = 'Missing parameters';
            break;
          }
          result = await nip04Encrypt(pt04, tp04e, nsecHex);
          break;
        }

        case 'nip04_decrypt': {
          if (!checkPermission(permissions, { method: 'nip04_decrypt' })) {
            error = 'Permission denied for nip04_decrypt';
            deniedPermission = { method: 'nip04_decrypt' };
            break;
          }
          const [tp04d, ct04] = request.params;
          if (!tp04d || !ct04) {
            error = 'Missing parameters';
            break;
          }
          result = await nip04Decrypt(ct04, tp04d, nsecHex);
          break;
        }

        case 'nip44_encrypt': {
          if (!checkPermission(permissions, { method: 'nip44_encrypt' })) {
            error = 'Permission denied for nip44_encrypt';
            deniedPermission = { method: 'nip44_encrypt' };
            break;
          }
          const [tp44e, pt44] = request.params;
          if (!tp44e || !pt44) {
            error = 'Missing parameters';
            break;
          }
          result = await nip44Encrypt(pt44, tp44e, nsecHex);
          break;
        }

        case 'nip44_decrypt': {
          if (!checkPermission(permissions, { method: 'nip44_decrypt' })) {
            error = 'Permission denied for nip44_decrypt';
            deniedPermission = { method: 'nip44_decrypt' };
            break;
          }
          const [tp44d, ct44] = request.params;
          if (!tp44d || !ct44) {
            error = 'Missing parameters';
            break;
          }
          result = await nip44Decrypt(ct44, tp44d, nsecHex);
          break;
        }

        case 'switch_relays': {
          // NIP-46: answer with the relays the signer listens on for this session, so the client
          // can follow them. A bunker:// session stores no relays of its own and its URI froze the
          // relay set of the day it paired, so answering only the stored relays (null for every
          // bunker:// session) left those clients on that day's set however it changed since.
          const base = this.baseRelayLookup ? await this.baseRelayLookup(connection.userId) : [];
          const relays = [...new Set([...connection.relays, ...base])].filter(
            (url) => SafeRelayUrlSchema.safeParse(url).success,
          );
          result = relays.length > 0 ? JSON.stringify(relays) : 'null';
          break;
        }

        case 'logout': {
          // NIP-46: the app no longer needs this session, and anything more it asks is refused. It can
          // only end the session the request came in on: no parameter is read, and the connection was
          // found by the key that signed the request. "ack" goes out once the session has ended, so an
          // app is never told so when it has not.
          await this.connections.logOutConnection(connection.id);
          // What the session was still waiting for is answered now, as when the operator revokes it.
          this.approvals.cancelForConnection(connection.id);
          this.logger.log(
            `Connection ${connection.id} logged out by ${clientPubkey.slice(0, 12)}...`,
          );
          result = 'ack';
          break;
        }

        default:
          error = `Unknown method: ${request.method}`;
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Internal error';
      this.logger.error(`RPC error for ${request.method}: ${error}`);
    }

    const durationMs = Date.now() - start;
    await this.connections.touchActivity(connection.id);

    // Surface a denied gated request as a PENDING permission request (allowed = false) so the operator
    // can approve it in the dashboard — the interactive approval flow extended to capabilities the
    // client exercises at runtime, not just those it declared on connect. Recorded once per
    // method/kind (a client retrying the same request cannot spam the queue), and it never downgrades
    // a grant. Not repeated when answering a request that was already held: that decision was made.
    if (deniedPermission && resolution === undefined) {
      try {
        await this.connections.requestPermissions(connection.id, [deniedPermission]);
      } catch (err) {
        this.logger.warn(`Failed to record pending permission request: ${err}`);
      }

      // Hold and ask: on an ASK connection the denial becomes a wait for the operator. The caller
      // tells the client to wait and answers when the hold ends. When no hold can be opened (too many
      // are open, or the id is in use for another request), when there is no link to send the client
      // (no PUBLIC_BASE_URL), when the caller says this request is too old to hold, or when it could
      // not be judged or answered anyway (see holdBlocker), the request is simply denied, with the
      // same text as ever. The pending row above is filed either way.
      const blocked = holdBlocker(request.method, request.params);
      if (blocked) {
        this.logger.warn(`Not holding ${request.method} for ${connection.name}: ${blocked}`);
      }
      if (connection.approvalMode === 'ASK' && holdAllowed && this.approvals.canAsk && !blocked) {
        const hold = this.approvals.open({
          userId: connection.userId,
          connectionId: connection.id,
          connectionName: connection.name,
          clientPubkey: connection.clientPubkey,
          requestId: request.id,
          fingerprint: fingerprintOf(request),
          permission: deniedPermission,
          preview: previewRequest(request.method, request.params),
        });
        if (hold) {
          this.logger.log(
            `Holding ${request.method} for ${connection.name} until the operator decides`,
          );
          return { id: request.id, hold };
        }
      }
    }

    await this.loggingService.logSigningAction({
      connectionId: connection.id,
      userId: connection.userId,
      connectionName: connection.name,
      clientPubkey: connection.clientPubkey,
      method: request.method,
      eventKind,
      // A refusal for want of permission is a DENIED, not an ERROR (which is a failure to answer).
      result: deniedPermission ? 'DENIED' : error ? 'ERROR' : 'APPROVED',
      durationMs,
      errorMessage: error,
      metadata: resolution ? { approval: resolution } : undefined,
    });
    await this.eventsService.publishUserActivity(connection.userId);

    return { id: request.id, result, error };
  }

  private async handleNewConnect(
    clientPubkey: string,
    signerPubkey: string,
    request: Nip46Request,
  ) {
    const secret = request.params[1];

    if (!this.pendingSecretLookup) {
      this.logger.debug(`No pending secret lookup configured`);
      return null;
    }

    if (!secret) {
      this.logger.debug(
        `No secret in connect from ${clientPubkey.slice(0, 12)}..., trying without`,
      );
      return null;
    }

    const info = this.pendingSecretLookup(signerPubkey, secret);
    if (!info) {
      this.logger.warn(
        `No matching pending secret for connect from ${clientPubkey.slice(0, 12)}...`,
      );
      return null;
    }

    this.logger.log(
      `Auto-creating connection for ${clientPubkey.slice(0, 12)}... via bunker:// URI`,
    );

    try {
      await this.connections.createConnection(
        info.userId,
        info.nsecKeyId,
        clientPubkey,
        {
          name: info.name,
          relays: [],
          secret,
          approvalMode: info.approvalMode,
        },
        info.permissions,
      );

      return this.connections.findByClientAndSigner(clientPubkey, signerPubkey);
    } catch (err) {
      this.logger.error(`Failed to auto-create connection: ${err}`);
      return null;
    }
  }
}
