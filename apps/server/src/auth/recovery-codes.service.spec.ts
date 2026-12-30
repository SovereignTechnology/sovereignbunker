import { describe, it, expect } from 'vitest';
import {
  RECOVERY_CODE_COUNT,
  generateRecoveryCodes,
  normalizeRecoveryCode,
} from './recovery-codes.service.js';

describe('recovery codes', () => {
  it('makes ten different codes, readable from paper, with one hash each', () => {
    const { codes, hashes } = generateRecoveryCodes('user-1');
    expect(codes).toHaveLength(RECOVERY_CODE_COUNT);
    expect(new Set(codes).size).toBe(RECOVERY_CODE_COUNT);
    expect(new Set(hashes).size).toBe(RECOVERY_CODE_COUNT);
    for (const code of codes)
      expect(code).toMatch(/^([0-9A-HJKMNP-TV-Z]{5}-){4}[0-9A-HJKMNP-TV-Z]{5}$/);
    for (const hash of hashes) expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('accepts what a person makes of a code, and nothing else', () => {
    const code = '01234-56789-ABCDE-FGHJK-MNPQR';
    const plain = '0123456789ABCDEFGHJKMNPQR';
    expect(normalizeRecoveryCode(code)).toBe(plain);
    expect(normalizeRecoveryCode(` ${code.toLowerCase().replace(/-/g, ' ')}\n`)).toBe(plain);
    expect(normalizeRecoveryCode(code.replace('0', 'o').replace('1', 'l'))).toBe(plain);
    expect(normalizeRecoveryCode(code.slice(1))).toBeNull();
    expect(normalizeRecoveryCode(`${code}0`)).toBeNull();
    expect(normalizeRecoveryCode(code.replace('A', 'U'))).toBeNull();
    expect(normalizeRecoveryCode('')).toBeNull();
  });
});
