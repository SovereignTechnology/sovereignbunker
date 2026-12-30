import type { Prisma } from '@/generated/prisma/client.js';

/**
 * An entry about the account itself in the activity log its owner sees on the dashboard. It belongs to
 * no connection, so it stays when connections are deleted.
 */
export function accountLogEntry(
  userId: string,
  method: 'totp_on' | 'totp_off' | 'recovery_code' | 'recovery_codes_new' | 'account_recovery',
  metadata: Prisma.InputJsonObject = {},
  result: 'APPROVED' | 'DENIED' = 'APPROVED',
): Prisma.SigningLogUncheckedCreateInput {
  return {
    userId,
    connectionId: null,
    connectionName: 'Account',
    clientPubkey: '',
    method,
    result,
    durationMs: 0,
    metadata,
  };
}
