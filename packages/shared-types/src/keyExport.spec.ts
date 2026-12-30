import { describe, it, expect } from 'vitest';
import { KeyExportRequestSchema, MIN_KEY_FILE_PASSWORD } from './keyExport.js';

const filePassword = 'x'.repeat(MIN_KEY_FILE_PASSWORD);
const ok = (body: unknown) => KeyExportRequestSchema.safeParse(body).success;

describe('KeyExportRequestSchema', () => {
  it('takes an encrypted export with a password for the file', () => {
    expect(ok({ format: 'ncryptsec', password: 'pw', filePassword })).toBe(true);
    expect(ok({ format: 'ncryptsec', password: 'pw' })).toBe(false);
    expect(ok({ format: 'ncryptsec', password: 'pw', filePassword: filePassword.slice(1) })).toBe(
      false,
    );
  });

  it('takes a raw export only when it is confirmed', () => {
    expect(ok({ format: 'nsec', password: 'pw', confirmRaw: true })).toBe(true);
    for (const confirmRaw of [undefined, false, 'true', 1]) {
      expect(ok({ format: 'nsec', password: 'pw', confirmRaw })).toBe(false);
    }
  });

  it('never falls back to a format, and refuses a mix of the two', () => {
    expect(ok({ password: 'pw', filePassword })).toBe(false);
    expect(ok({ password: 'pw', confirmRaw: true })).toBe(false);
    expect(ok({ format: 'hex', password: 'pw', confirmRaw: true })).toBe(false);
    expect(ok({ format: 'nsec', password: 'pw', confirmRaw: true, filePassword })).toBe(false);
  });

  it('always needs the password', () => {
    expect(ok({ format: 'nsec', confirmRaw: true })).toBe(false);
    expect(ok({ format: 'nsec', confirmRaw: true, password: '' })).toBe(false);
    expect(ok({ format: 'nsec', confirmRaw: true, password: { $ne: '' } })).toBe(false);
  });

  it('reads a code as people type it, and nothing else as a code', () => {
    const parse = (code: unknown) =>
      KeyExportRequestSchema.safeParse({ format: 'nsec', password: 'pw', confirmRaw: true, code });
    expect(parse(' 123 456 ').data?.code).toBe('123456');
    for (const bad of ['', '12345', '1234567', 'abcdef', 123456, '1'.repeat(17)]) {
      expect(parse(bad).success).toBe(false);
    }
  });
});
