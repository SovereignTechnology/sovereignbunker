import { Injectable } from '@nestjs/common';
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  createHash,
  scryptSync,
  createHmac,
} from 'node:crypto';

/** Marker for the pre-v3 purpose-less ciphertext format (single global key). */
const V2_PREFIX = 'v2:';
/**
 * Purpose-specific ciphertext (v3). The raw purpose key in the environment selects the AES key, so a
 * v3 payload is only decryptable by the purpose it was written for (plus the same env value). The
 * purpose is NOT stored in the payload; it is implied by which table column the payload lives in
 * (nsec_keys.encrypted_nsec vs users.totp_secret), which is enforced by the call sites.
 */
const V3_PREFIX = 'v3:';

/**
 * scrypt cost parameters for passphrase-derived keys. Stable and documented: changing them changes
 * the derived key and would break decryption of v2 data. maxmem is raised to fit N=2^15.
 */
const SCRYPT_PARAMS = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 } as const;

/**
 * Fixed application salt for the global-key KDF. A single global secret has exactly one target, so a
 * per-record salt buys little here; scrypt's cost factor is what raises offline-guessing cost. The
 * value provides domain separation and must remain stable to keep existing v2 data decryptable.
 */
const SCRYPT_SALT = Buffer.from('bunker46:encryption-key:v2');
/** v3 purpose keys get their own domain-separated salt (purpose is mixed in per derive). */
const v3Salt = (purpose: Purpose) => Buffer.from(`bunker46:encryption-key:v3:${purpose}`);

/** What the ciphertext protects. Kept out of the payload; supplied by the call site. */
export type Purpose = 'nsec' | 'totp';

/**
 * Decode an env key as a raw 32-byte AES key when it is hex (64 chars) or canonical base64 /
 * base64url that decodes to exactly 32 bytes (e.g. `openssl rand -base64 32`). Returns null for
 * anything else, which is then treated as a passphrase. Round-trip checks reject lenient/partial
 * base64 so a normal passphrase is never mistaken for a raw key.
 *
 * Footgun, knowingly accepted: a passphrase that happens to be exactly 64 hex chars or canonical
 * 32-byte base64 (e.g. all "A"s) is taken as a raw key and used directly. Such values are extremely
 * unlikely for a human-chosen passphrase, are rejected as low-entropy by the production env check
 * (serverEnvSchema), and only affect NEW (v2) writes — legacy data still decrypts via legacyKey.
 */
function decodeRaw32(value: string): Buffer | null {
  if (/^[0-9a-fA-F]{64}$/.test(value)) return Buffer.from(value, 'hex');
  const b64 = Buffer.from(value, 'base64');
  if (b64.length === 32 && b64.toString('base64') === value) return b64;
  const b64url = Buffer.from(value, 'base64url');
  if (b64url.length === 32 && b64url.toString('base64url') === value) return b64url;
  return null;
}

/**
 * Derive the AES-256 key for the current (v2) format:
 * - a real 32-byte random key (hex/base64) is used directly — recommended, and fast; or
 * - any other secret is treated as a passphrase and stretched with scrypt, so a human-chosen key
 *   has meaningful resistance to offline guessing instead of a single SHA-256 pass.
 *
 * Derivation runs once at startup, so decrypt/encrypt on the signing hot path stay cheap regardless.
 */
function deriveKey(rawKey: string, salt: Buffer = SCRYPT_SALT): Buffer {
  return decodeRaw32(rawKey) ?? scryptSync(rawKey, salt, 32, SCRYPT_PARAMS);
}

@Injectable()
export class EncryptionService {
  /** Key for the current (v2) format. */
  private readonly key: Buffer;
  /** Legacy key (plain SHA-256 of the raw secret); used only to decrypt pre-v2 ciphertext. */
  private readonly legacyKey: Buffer;
  /** Purpose-specific v3 keys, derived once at startup. null when the purpose env var is unset. */
  private readonly purposeKeys: Record<Purpose, Buffer | null>;

  constructor() {
    const rawKey = process.env['ENCRYPTION_KEY'];
    if (!rawKey || rawKey.length < 32) {
      throw new Error('ENCRYPTION_KEY must be at least 32 characters');
    }
    this.legacyKey = createHash('sha256').update(rawKey).digest();
    this.key = deriveKey(rawKey);
    // Purpose keys are optional. When set they get their own derivation (v3Salt) so the same
    // passphrase used for both ENCRYPTION_KEY and e.g. TOTP_ENCRYPTION_KEY still yields distinct
    // AES keys per purpose; when unset, the purpose falls back to the v2 main key (existing data
    // stays readable, new writes stay v2 — zero behaviour change on upgrade).
    this.purposeKeys = {
      nsec: process.env['NSEC_ENCRYPTION_KEY']
        ? deriveKey(process.env['NSEC_ENCRYPTION_KEY'], v3Salt('nsec'))
        : null,
      totp: process.env['TOTP_ENCRYPTION_KEY']
        ? deriveKey(process.env['TOTP_ENCRYPTION_KEY'], v3Salt('totp'))
        : null,
    };
  }

  /** Encrypt with the default (main) key — v3 when a purpose key exists, else v2. */
  encrypt(plaintext: string): string {
    return this.encryptFor('nsec', plaintext);
  }

  /**
   * Purpose-aware encrypt. Uses the v3 format with the purpose key when one is configured,
   * otherwise the v2 format with the main key (byte-identical to the pre-split behaviour).
   */
  encryptFor(purpose: Purpose, plaintext: string): string {
    const purposeKey = this.purposeKeys[purpose];
    if (!purposeKey) return this.v2Encrypt(plaintext, this.key, V2_PREFIX);
    return this.v2Encrypt(plaintext, purposeKey, V3_PREFIX);
  }

  private v2Encrypt(plaintext: string, key: Buffer, prefix: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return prefix + Buffer.concat([iv, tag, encrypted]).toString('base64');
  }

  private decryptWithKey(payload: string, key: Buffer): string {
    const buf = Buffer.from(payload, 'base64');
    const iv = buf.subarray(0, 12);
    const tag = buf.subarray(12, 28);
    const encrypted = buf.subarray(28);
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return decipher.update(encrypted) + decipher.final('utf8');
  }

  /**
   * Purpose-aware decrypt. v3 payloads require the matching purpose key to have been configured
   * (they are unreadable otherwise — removing a purpose key is a deliberate lockout). v2 and
   * legacy (pre-v2) payloads are always tried against the main key, so old rows keep working
   * regardless of which purpose key is set.
   */
  decryptFor(purpose: Purpose, ciphertext: string): string {
    if (ciphertext.startsWith(V3_PREFIX)) {
      const purposeKey = this.purposeKeys[purpose];
      if (!purposeKey) {
        throw new Error(
          `Cannot decrypt v3 (${purpose}) ciphertext: ${purpose.toUpperCase()}_ENCRYPTION_KEY is not set`,
        );
      }
      return this.decryptWithKey(ciphertext.slice(V3_PREFIX.length), purposeKey);
    }
    if (ciphertext.startsWith(V2_PREFIX)) {
      return this.decryptWithKey(ciphertext.slice(V2_PREFIX.length), this.key);
    }
    return this.decryptWithKey(ciphertext, this.legacyKey);
  }

  /** Legacy entry point kept for the v2/legacy formats; new code must use {@link decryptFor}. */
  decrypt(ciphertext: string): string {
    return this.decryptFor('nsec', ciphertext);
  }

  /**
   * True when this purpose has a dedicated key configured and the payload is not yet v3 — i.e. the
   * row should be re-encrypted on next touch so the split actually takes effect.
   */
  needsRewrite(purpose: Purpose, ciphertext: string): boolean {
    return this.purposeKeys[purpose] !== null && !ciphertext.startsWith(V3_PREFIX);
  }

  /** Keyed hash of a connection pairing secret (stored value; `hmac:` prefixed hex). */
  hmacSecret(secret: string): string {
    return `hmac:${createHmac('sha256', this.key).update(`connection-secret:v1:${secret}`).digest('hex')}`;
  }
}
