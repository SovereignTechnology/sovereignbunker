import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createHash, createCipheriv, randomBytes } from 'node:crypto';
import { EncryptionService } from './encryption.service.js';

const PASSPHRASE_KEY = 'a-very-secure-test-key-that-is-32chars!';
const HEX_KEY = 'a'.repeat(64); // 32 bytes as hex
const BASE64_KEY = randomBytes(32).toString('base64'); // 32 bytes as base64

/** Re-create the pre-v2 (legacy) ciphertext format: SHA-256(rawKey) + AES-256-GCM, no prefix. */
function legacyEncrypt(rawKey: string, plaintext: string): string {
  const key = createHash('sha256').update(rawKey).digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, enc]).toString('base64');
}

describe('EncryptionService', () => {
  let service: EncryptionService;

  beforeEach(() => {
    vi.stubEnv('ENCRYPTION_KEY', PASSPHRASE_KEY);
    service = new EncryptionService();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('should encrypt and decrypt a string', () => {
    const plaintext = 'nsec1abc123secretkey';
    const encrypted = service.encrypt(plaintext);
    expect(encrypted).not.toBe(plaintext);
    expect(service.decrypt(encrypted)).toBe(plaintext);
  });

  it('should produce different ciphertexts for same plaintext', () => {
    const a = service.encrypt('same-text');
    const b = service.encrypt('same-text');
    expect(a).not.toBe(b);
  });

  it('tags new ciphertext with the v2 format prefix', () => {
    expect(service.encrypt('x').startsWith('v2:')).toBe(true);
  });

  it('still decrypts legacy (pre-v2) ciphertext encrypted with the same key', () => {
    const legacy = legacyEncrypt(PASSPHRASE_KEY, 'nsec1legacysecret');
    expect(legacy.startsWith('v2:')).toBe(false);
    expect(service.decrypt(legacy)).toBe('nsec1legacysecret');
  });

  it('still decrypts legacy ciphertext when ENCRYPTION_KEY is a raw hex key', () => {
    // legacyKey is sha256(rawKey) regardless of key format, so raw-key deployments must also be
    // able to read pre-v2 data written before the upgrade.
    vi.stubEnv('ENCRYPTION_KEY', HEX_KEY);
    const legacy = legacyEncrypt(HEX_KEY, 'nsec1legacy-hex');
    const s = new EncryptionService();
    expect(s.decrypt(legacy)).toBe('nsec1legacy-hex');
  });

  it('rejects legacy ciphertext decrypted with the wrong key (GCM auth fails)', () => {
    const legacy = legacyEncrypt('a-totally-different-key-32-characters!!', 'secret');
    expect(() => service.decrypt(legacy)).toThrow();
  });

  it('rejects a tampered legacy auth tag', () => {
    const legacy = legacyEncrypt(PASSPHRASE_KEY, 'secret');
    const buf = Buffer.from(legacy, 'base64');
    buf[13] ^= 0xff; // flip a bit inside the 16-byte GCM tag (offset 12..27)
    expect(() => service.decrypt(buf.toString('base64'))).toThrow();
  });

  it('throws when ENCRYPTION_KEY is too short', () => {
    vi.stubEnv('ENCRYPTION_KEY', 'short');
    expect(() => new EncryptionService()).toThrow(/at least 32 characters/);
  });

  describe('raw 32-byte keys (recommended)', () => {
    it('accepts a 64-char hex key and round-trips', () => {
      vi.stubEnv('ENCRYPTION_KEY', HEX_KEY);
      const s = new EncryptionService();
      const enc = s.encrypt('secret');
      expect(enc.startsWith('v2:')).toBe(true);
      expect(s.decrypt(enc)).toBe('secret');
    });

    it('accepts a base64-encoded 32-byte key and round-trips', () => {
      vi.stubEnv('ENCRYPTION_KEY', BASE64_KEY);
      const s = new EncryptionService();
      expect(s.decrypt(s.encrypt('secret'))).toBe('secret');
    });

    it('a different key cannot decrypt raw-key ciphertext (GCM auth fails)', () => {
      vi.stubEnv('ENCRYPTION_KEY', HEX_KEY);
      const enc = new EncryptionService().encrypt('secret');
      vi.stubEnv('ENCRYPTION_KEY', PASSPHRASE_KEY);
      expect(() => new EncryptionService().decrypt(enc)).toThrow();
    });
  });
});

describe('purpose keys (v3)', () => {
  const NSEC_KEY = '1'.repeat(64);
  const TOTP_KEY = '2'.repeat(64);

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('without purpose keys, encrypt/decrypt stay in the v2 format', () => {
    vi.stubEnv('ENCRYPTION_KEY', PASSPHRASE_KEY);
    vi.stubEnv('NSEC_ENCRYPTION_KEY', '');
    vi.stubEnv('TOTP_ENCRYPTION_KEY', '');
    const s = new EncryptionService();
    expect(s.encryptFor('nsec', 'secret').startsWith('v2:')).toBe(true);
    expect(s.encryptFor('totp', 'secret').startsWith('v2:')).toBe(true);
    expect(s.needsRewrite('nsec', 'v2:whatever')).toBe(false);
    expect(s.needsRewrite('totp', 'v2:whatever')).toBe(false);
  });

  it('with a purpose key, writes v3 and round-trips; the main key alone cannot read it', () => {
    vi.stubEnv('ENCRYPTION_KEY', PASSPHRASE_KEY);
    vi.stubEnv('TOTP_ENCRYPTION_KEY', TOTP_KEY);
    const s = new EncryptionService();
    const ct = s.encryptFor('totp', 'totp-secret');
    expect(ct.startsWith('v3:')).toBe(true);
    expect(s.decryptFor('totp', ct)).toBe('totp-secret');
    // The same service cannot read a v3 payload under the wrong purpose...
    expect(() => s.decryptFor('nsec', ct)).toThrow();
  });

  it('v3 nsec payloads survive a main-key rotation only when the purpose key is stable', () => {
    vi.stubEnv('ENCRYPTION_KEY', PASSPHRASE_KEY);
    vi.stubEnv('NSEC_ENCRYPTION_KEY', NSEC_KEY);
    const first = new EncryptionService();
    const ct = first.encryptFor('nsec', 'nsec1xyz');
    // Attacker who gets ENCRYPTION_KEY alone cannot open the v3 payload:
    vi.stubEnv('NSEC_ENCRYPTION_KEY', '');
    const attackerView = new EncryptionService();
    expect(() => attackerView.decryptFor('nsec', ct)).toThrow(/NSEC_ENCRYPTION_KEY is not set/);
    // ...and the legitimate operator with the purpose key can:
    vi.stubEnv('NSEC_ENCRYPTION_KEY', NSEC_KEY);
    const rotated = new EncryptionService();
    vi.stubEnv('ENCRYPTION_KEY', 'a-completely-different-main-key-32chars!');
    const afterRotation = new EncryptionService();
    expect(afterRotation.decryptFor('nsec', ct)).toBe('nsec1xyz');
    expect(rotated.decryptFor('nsec', ct)).toBe('nsec1xyz');
  });

  it('legacy v2/unprefixed ciphertext still decrypts through decryptFor', () => {
    vi.stubEnv('ENCRYPTION_KEY', PASSPHRASE_KEY);
    vi.stubEnv('TOTP_ENCRYPTION_KEY', TOTP_KEY);
    const s = new EncryptionService();
    const v2 = s.encrypt('legacy-secret'); // encrypt() == nsec path without a purpose key set... nsec has none here
    expect(s.decryptFor('totp', v2)).toBe('legacy-secret');
    const legacy = (() => {
      const key = createHash('sha256').update(PASSPHRASE_KEY).digest();
      const iv = randomBytes(12);
      const c = createCipheriv('aes-256-gcm', key, iv);
      const enc = Buffer.concat([c.update('pre-v2-secret', 'utf8'), c.final()]);
      return Buffer.concat([iv, c.getAuthTag(), enc]).toString('base64');
    })();
    expect(s.decryptFor('nsec', legacy)).toBe('pre-v2-secret');
  });

  it('needsRewrite flips once a purpose key exists for a v2 payload', () => {
    vi.stubEnv('ENCRYPTION_KEY', PASSPHRASE_KEY);
    const before = new EncryptionService();
    expect(before.needsRewrite('nsec', 'v2:abc')).toBe(false);
    vi.stubEnv('NSEC_ENCRYPTION_KEY', NSEC_KEY);
    const after = new EncryptionService();
    expect(after.needsRewrite('nsec', 'v2:abc')).toBe(true);
    expect(after.needsRewrite('nsec', 'v3:abc')).toBe(false);
  });

  it('hmacSecret is stable, domain-separated and prefixed', () => {
    vi.stubEnv('ENCRYPTION_KEY', PASSPHRASE_KEY);
    const s = new EncryptionService();
    const a = s.hmacSecret('pairing-secret');
    expect(a).toBe(s.hmacSecret('pairing-secret'));
    expect(a).not.toBe(s.hmacSecret('other'));
    expect(a.startsWith('hmac:')).toBe(true);
    expect(a.slice('hmac:'.length)).toMatch(/^[0-9a-f]{64}$/);
  });
});
