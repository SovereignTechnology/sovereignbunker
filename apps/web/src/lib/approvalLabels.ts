import { LOGIN_EVENT_KIND, type PendingApprovalDto } from '@bunker46/shared-types';

const KIND_LABELS: Record<number, string> = {
  0: 'Update your profile',
  1: 'Publish a note',
  3: 'Update your follow list',
  4: 'Send an encrypted direct message',
  5: 'Ask relays to delete events',
  7: 'React to a note',
  22242: 'Authenticate to a relay',
  24133: 'Sign a remote-signer message',
  [LOGIN_EVENT_KIND]: 'Sign in to a website (HTTP auth)',
};
const METHOD_LABELS: Record<string, string> = {
  nip04_encrypt: 'Encrypt a message (NIP-04)',
  nip04_decrypt: 'Decrypt a message (NIP-04)',
  nip44_encrypt: 'Encrypt a message (NIP-44)',
  nip44_decrypt: 'Decrypt a message (NIP-44)',
};

/** What a held request would do, in words. */
export function approvalWhat(a: Pick<PendingApprovalDto, 'method' | 'kind'>): string {
  return a.method === 'sign_event'
    ? (KIND_LABELS[a.kind ?? -1] ?? 'Sign an event')
    : (METHOD_LABELS[a.method] ?? a.method);
}
