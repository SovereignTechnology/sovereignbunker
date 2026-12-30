import * as argon2 from 'argon2';
import type { PrismaClient } from '@/generated/prisma/client.js';
import { accountLogEntry } from './account-log.js';

export interface RecoverAccountOptions {
  username: string;
  /** Set this password. Unset: the password stays. */
  newPassword?: string;
  /** Turn TOTP off and drop its recovery codes. */
  disableTotp?: boolean;
}

export interface RecoveredAccount {
  passwordChanged: boolean;
  /** Whether the account asks for a TOTP code from now on. */
  totpEnabled: boolean;
  /** Passkeys are left alone; whoever holds one can still sign in. */
  passkeys: number;
}

/** Longer than a login or a token renewal takes, both of which may be under way during a recovery. */
const IN_FLIGHT_MS = 2_000;

/**
 * Let an owner back in who lost their password or their authenticator. This asks for no credential, so
 * it must never be reachable over the network: only `cli/recover-account.ts` calls it.
 */
export async function recoverAccount(
  prisma: PrismaClient,
  { username, newPassword, disableTotp = false }: RecoverAccountOptions,
  inFlightMs = IN_FLIGHT_MS,
): Promise<RecoveredAccount> {
  if (newPassword === undefined && !disableTotp) {
    throw new Error('Nothing to do: set a new password, turn TOTP off, or both');
  }
  const passwordHash = newPassword === undefined ? undefined : await argon2.hash(newPassword);

  const { userId, result } = await prisma.$transaction(async (tx) => {
    const found = await tx.user.findUnique({ where: { username }, select: { id: true } });
    if (!found) throw new Error(`There is no user named "${username}"`);
    const user = await tx.user.update({
      where: { id: found.id },
      data: {
        ...(passwordHash !== undefined && { passwordHash }),
        ...(disableTotp && { totpSecret: null, totpEnabled: false }),
      },
      select: { id: true, totpEnabled: true },
    });
    if (disableTotp) await tx.recoveryCode.deleteMany({ where: { userId: user.id } });
    await tx.session.deleteMany({ where: { userId: user.id } });
    await tx.signingLog.create({
      data: accountLogEntry(user.id, 'account_recovery', {
        passwordChanged: passwordHash !== undefined,
        totpDisabled: disableTotp,
      }),
    });
    return {
      userId: user.id,
      result: {
        passwordChanged: passwordHash !== undefined,
        totpEnabled: user.totpEnabled,
        passkeys: await tx.passkey.count({ where: { userId: user.id } }),
      },
    };
  });

  // A login that had already checked the old password, or a renewal that had already spent its token,
  // writes its session only after the delete above. The owner cannot have signed in again yet.
  await new Promise((resolve) => setTimeout(resolve, inFlightMs));
  await prisma.session.deleteMany({ where: { userId } });
  return result;
}
