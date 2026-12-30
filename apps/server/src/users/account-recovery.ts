import * as argon2 from 'argon2';
import type { Prisma, PrismaClient } from '@/generated/prisma/client.js';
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

/** Longer than any request takes that checks a password and then writes, such as a login. */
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
  const found = await prisma.user.findUnique({ where: { username }, select: { id: true } });
  if (!found) throw new Error(`There is no user named "${username}"`);
  const userId = found.id;

  const apply = async (tx: Prisma.TransactionClient): Promise<RecoveredAccount> => {
    const user = await tx.user.update({
      where: { id: userId },
      data: {
        ...(passwordHash !== undefined && { passwordHash }),
        ...(disableTotp && { totpSecret: null, totpEnabled: false }),
      },
      select: { totpEnabled: true },
    });
    if (disableTotp) await tx.recoveryCode.deleteMany({ where: { userId } });
    await tx.session.deleteMany({ where: { userId } });
    return {
      passwordChanged: passwordHash !== undefined,
      totpEnabled: user.totpEnabled,
      passkeys: await tx.passkey.count({ where: { userId } }),
    };
  };

  await prisma.$transaction(async (tx) => {
    await apply(tx);
    await tx.signingLog.create({
      data: accountLogEntry(userId, 'account_recovery', {
        passwordChanged: passwordHash !== undefined,
        totpDisabled: disableTotp,
      }),
    });
  });
  // A request that had already checked the old password (a login, a password change, turning TOTP on)
  // may write only now. Everything is done once more, so that it does not outlast the recovery; the
  // owner cannot have signed in again yet.
  await new Promise((resolve) => setTimeout(resolve, inFlightMs));
  return prisma.$transaction(apply);
}
