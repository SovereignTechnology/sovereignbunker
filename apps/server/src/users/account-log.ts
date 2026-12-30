import type { Prisma } from '@/generated/prisma/client.js';

/**
 * An entry about the account itself in the activity log its owner sees on the dashboard. It belongs to
 * no connection, so it stays when connections are deleted.
 */
export function accountLogEntry(
  userId: string,
  method: 'recovery_code' | 'recovery_codes_new' | 'account_recovery',
  metadata: Prisma.InputJsonObject,
): Prisma.SigningLogUncheckedCreateInput {
  return {
    userId,
    connectionId: null,
    connectionName: 'Account',
    clientPubkey: '',
    method,
    result: 'APPROVED',
    durationMs: 0,
    metadata,
  };
}
