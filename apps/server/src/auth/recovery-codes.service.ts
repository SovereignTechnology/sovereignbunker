import { ForbiddenException, Injectable } from '@nestjs/common';
import { createHash, randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service.js';
import { accountLogEntry } from '../users/account-log.js';

/** How many codes an account gets at a time. */
export const RECOVERY_CODE_COUNT = 10;

/** Crockford's base32: no I, L, O or U, so a code copied from paper is not misread. */
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
/** 25 characters of 5 bits each. */
const CODE_LENGTH = 25;
const GROUP = 5;

function generateCode(): string {
  // 256 is a multiple of 32, so the remainder is unbiased.
  const chars = Array.from(randomBytes(CODE_LENGTH), (byte) => ALPHABET.charAt(byte % 32)).join('');
  return chars.match(new RegExp(`.{${GROUP}}`, 'g'))!.join('-');
}

/** The code as it was handed out, however it was typed; null when it cannot be one of ours. */
export function normalizeRecoveryCode(input: string): string | null {
  const code = input.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return code.length === CODE_LENGTH && [...code].every((c) => ALPHABET.includes(c)) ? code : null;
}

/**
 * What is stored for a code. A code is 125 random bits, not something a person chose, so guessing it
 * from a plain hash is out of reach and a slow password hash would add nothing. It is not keyed on
 * purpose: the codes keep working when the server's keys are rotated or lost, which is when a TOTP
 * secret can no longer be read.
 */
function hashRecoveryCode(userId: string, normalizedCode: string): string {
  return createHash('sha256')
    .update(`bunker46:recovery-code:v1:${userId}:${normalizedCode}`)
    .digest('hex');
}

/** Ten new codes to show once, and the hashes to store. */
export function generateRecoveryCodes(userId: string): { codes: string[]; hashes: string[] } {
  const codes = Array.from({ length: RECOVERY_CODE_COUNT }, generateCode);
  const hashes = codes.map((code) => hashRecoveryCode(userId, normalizeRecoveryCode(code)!));
  return { codes, hashes };
}

interface Context {
  ipAddress?: string;
  userAgent?: string;
}

@Injectable()
export class RecoveryCodesService {
  constructor(private readonly prisma: PrismaService) {}

  async countLeft(userId: string): Promise<number> {
    return this.prisma.recoveryCode.count({ where: { userId } });
  }

  /** Use up a code. Returns how many are left, or null when the code is not valid (any more). */
  async use(userId: string, input: string, context?: Context): Promise<number | null> {
    const code = normalizeRecoveryCode(input);
    const left = code ? await this.spend(userId, hashRecoveryCode(userId, code), context) : null;
    if (left !== null) return left;
    // Whoever gets here knew the password, so the owner should be able to see it.
    await this.prisma.signingLog.create({
      data: accountLogEntry(
        userId,
        'recovery_code',
        { ipAddress: context?.ipAddress ?? null },
        'DENIED',
      ),
    });
    return null;
  }

  private spend(userId: string, codeHash: string, context?: Context): Promise<number | null> {
    return this.prisma.$transaction(async (tx) => {
      // The delete is the check: of two requests with the same code only one removes the row.
      const used = await tx.recoveryCode.deleteMany({ where: { userId, codeHash } });
      if (used.count !== 1) return null;
      const left = await tx.recoveryCode.count({ where: { userId } });
      await tx.signingLog.create({
        data: accountLogEntry(userId, 'recovery_code', {
          codesLeft: left,
          ipAddress: context?.ipAddress ?? null,
        }),
      });
      return left;
    });
  }

  /** Replace all codes of an account that has TOTP on. Returns the new ones, to show once. */
  async replace(userId: string, context?: Context): Promise<string[]> {
    const { codes, hashes } = generateRecoveryCodes(userId);
    await this.prisma.$transaction(async (tx) => {
      // Also locks the user row: two replacements at once must not leave twenty working codes.
      const user = await tx.user.updateMany({
        where: { id: userId, totpEnabled: true },
        data: { updatedAt: new Date() },
      });
      if (user.count !== 1) throw new ForbiddenException('TOTP not enabled');
      await tx.recoveryCode.deleteMany({ where: { userId } });
      await tx.recoveryCode.createMany({
        data: hashes.map((codeHash) => ({ userId, codeHash })),
      });
      await tx.signingLog.create({
        data: accountLogEntry(userId, 'recovery_codes_new', {
          ipAddress: context?.ipAddress ?? null,
        }),
      });
    });
    return codes;
  }
}
